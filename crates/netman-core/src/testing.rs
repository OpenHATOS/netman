//! In-memory adapter for tests.
use crate::{
    adapter::{Adapter, ControllerInfo, GuardFinding, Planned},
    catalog::{Operation, Verb},
    error::{self, Delivery, VendorError},
    model::{Kind, KindSchema, Resource, Settings},
};
use async_trait::async_trait;
use std::sync::{Mutex, MutexGuard};

struct State {
    resources: Vec<Resource>,
    fail_next: Option<VendorError>,
    apply_then_fail: Option<VendorError>,
    drop_keys: Vec<String>,
    guard: GuardFinding,
    offline: bool,
    next_id: u64,
}

pub struct FakeAdapter {
    state: Mutex<State>,
    pub calls: Mutex<Vec<String>>,
}

impl FakeAdapter {
    #[must_use]
    pub fn new(resources: Vec<Resource>) -> Self {
        Self {
            state: Mutex::new(State {
                resources,
                fail_next: None,
                apply_then_fail: None,
                drop_keys: Vec::new(),
                guard: GuardFinding::Safe,
                offline: false,
                next_id: 0,
            }),
            calls: Mutex::new(Vec::new()),
        }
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

    fn call(&self, name: &str) -> Result<MutexGuard<'_, State>, VendorError> {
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
        true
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
        Ok(self
            .call("get")?
            .resources
            .iter()
            .find(|r| r.kind == kind && r.id == id)
            .cloned())
    }
    async fn create(&self, kind: Kind, settings: &Settings) -> Result<String, VendorError> {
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
        completed(&mut state)?;
        Ok(id)
    }
    async fn update(&self, current: &Resource, patch: &Settings) -> Result<(), VendorError> {
        let mut state = self.call("update")?;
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
        completed(&mut state)
    }
    async fn delete(&self, current: &Resource) -> Result<(), VendorError> {
        let mut state = self.call("delete")?;
        let index = state
            .resources
            .iter()
            .position(|r| r.kind == current.kind && r.id == current.id)
            .ok_or_else(missing)?;
        state.resources.remove(index);
        completed(&mut state)
    }
    async fn guard(&self, _planned: &Planned<'_>) -> Result<GuardFinding, VendorError> {
        Ok(self.call("guard")?.guard.clone())
    }
}
