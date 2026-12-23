use crate::{
    adapter::Adapter,
    catalog::{Operation, Verb},
    error::{Error, Result},
    model::{Kind, KindSchema, Resource, Settings},
    pipeline::Intent,
    redact,
    store::{Action, Change, ChangeFilter, Origin, Scope, Store, parse_id},
};
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::task::{Id, JoinHandle};

#[derive(Clone)]
pub struct Engine {
    pub(crate) scope: Scope,
    pub(crate) address: Option<String>,
    pub(crate) adapter: Arc<dyn Adapter>,
    pub(crate) store: Arc<Store>,
    pub(crate) drain: Arc<ChangeDrain>,
    pub(crate) change_wait: Duration,
    pub(crate) settle_delay: Duration,
}

/// Shutdown coordination independent of the adapter and encrypted store.
pub struct ChangeDrain {
    pub(crate) lock: tokio::sync::Mutex<()>,
    pub(crate) accepting: tokio::sync::watch::Sender<bool>,
    gate: Mutex<DrainState>,
    #[cfg(test)]
    before_send: Mutex<Option<SendPause>>,
    #[cfg(test)]
    lock_wait: Mutex<Option<Arc<tokio::sync::Notify>>>,
    #[cfg(test)]
    after_send: Mutex<Option<SendPause>>,
}

#[derive(Default)]
struct DrainState {
    sending: Option<Id>,
    tasks: Vec<JoinHandle<()>>,
}

pub(crate) struct Sending<'a>(&'a ChangeDrain);
impl Drop for Sending<'_> {
    fn drop(&mut self) {
        self.0.gate().sending = None;
    }
}

#[cfg(test)]
type SendPause = (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>);

impl ChangeDrain {
    fn new() -> Self {
        Self {
            lock: tokio::sync::Mutex::new(()),
            accepting: tokio::sync::watch::channel(true).0,
            gate: Mutex::new(DrainState::default()),
            #[cfg(test)]
            before_send: Mutex::new(None),
            #[cfg(test)]
            lock_wait: Mutex::new(None),
            #[cfg(test)]
            after_send: Mutex::new(None),
        }
    }

    fn gate(&self) -> MutexGuard<'_, DrainState> {
        self.gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Refuse new and queued changes; cancel preparations that have not committed to sending.
    pub fn stop_accepting(&self) {
        let gate = self.gate();
        self.accepting.send_replace(false);
        for task in &gate.tasks {
            if Some(task.id()) != gate.sending {
                task.abort();
            }
        }
    }

    pub(crate) fn spawn(
        &self,
        work: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<()> {
        let mut gate = self.gate();
        if !*self.accepting.borrow() {
            return Err(Error::Locked("engine is locking".into()));
        }
        gate.tasks.retain(|task| !task.is_finished());
        gate.tasks.push(tokio::spawn(work));
        Ok(())
    }

    pub(crate) fn begin_send(&self) -> Result<Sending<'_>> {
        let mut gate = self.gate();
        if !*self.accepting.borrow() {
            return Err(Error::Locked("engine is locking".into()));
        }
        gate.sending = Some(tokio::task::id());
        Ok(Sending(self))
    }

    /// Wait for the current change to complete, up to the supplied limit.
    pub async fn finish_current(&self, limit: Duration) -> bool {
        tokio::time::timeout(limit, self.lock.lock()).await.is_ok()
    }

    /// Whether an owned change task is still running.
    pub fn has_running_tasks(&self) -> bool {
        self.gate().tasks.iter().any(|task| !task.is_finished())
    }

    /// Cancel all remaining change tasks after the drain deadline.
    pub fn abort_tasks(&self) {
        for task in &self.gate().tasks {
            task.abort();
        }
    }

    /// Join all registered tasks after admission has closed.
    pub async fn join_tasks(&self) {
        let tasks = std::mem::take(&mut self.gate().tasks);
        for task in tasks {
            let _ = task.await;
        }
    }

    #[cfg(test)]
    fn pause(slot: &Mutex<Option<SendPause>>) -> SendPause {
        let pair = (
            Arc::new(tokio::sync::Notify::new()),
            Arc::new(tokio::sync::Notify::new()),
        );
        *slot.lock().unwrap() = Some(pair.clone());
        pair
    }
    #[cfg(test)]
    pub(crate) fn watch_lock_wait(&self) -> Arc<tokio::sync::Notify> {
        let entered = Arc::new(tokio::sync::Notify::new());
        *self.lock_wait.lock().unwrap() = Some(entered.clone());
        entered
    }

    pub(crate) async fn acquire(&self) -> tokio::sync::MutexGuard<'_, ()> {
        #[cfg(not(test))]
        {
            self.lock.lock().await
        }
        #[cfg(test)]
        {
            use std::future::{Future, poll_fn};
            let lock = self.lock.lock();
            tokio::pin!(lock);
            poll_fn(|cx| {
                let result = lock.as_mut().poll(cx);
                if result.is_pending()
                    && let Some(entered) = self.lock_wait.lock().unwrap().take()
                {
                    entered.notify_one();
                }
                result
            })
            .await
        }
    }

    #[cfg(test)]
    pub(crate) fn pause_before_send(&self) -> SendPause {
        Self::pause(&self.before_send)
    }
    #[cfg(test)]
    pub(crate) fn pause_after_send_transition(&self) -> SendPause {
        Self::pause(&self.after_send)
    }
    #[cfg(test)]
    pub(crate) async fn wait_send_pause(&self, after: bool) {
        let slot = if after {
            &self.after_send
        } else {
            &self.before_send
        };
        let pause = slot.lock().unwrap().take();
        if let Some((entered, release)) = pause {
            entered.notify_one();
            release.notified().await;
        }
    }
}

pub struct Request {
    pub inputs: Settings,
    pub options: ChangeOptions,
    pub origin: Origin,
}

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct ChangeOptions {
    pub dry_run: bool,
    pub force: bool,
    pub overwrite: bool,
}

impl Engine {
    #[must_use]
    pub fn new(scope: Scope, adapter: Arc<dyn Adapter>, store: Arc<Store>) -> Self {
        Self {
            scope,
            address: None,
            adapter,
            store,
            drain: Arc::new(ChangeDrain::new()),
            change_wait: Duration::from_secs(30),
            settle_delay: Duration::from_secs(10),
        }
    }

    #[must_use]
    pub fn with_address(mut self, address: String) -> Self {
        self.address = Some(address);
        self
    }

    pub(crate) fn matches_address(&self, change: &crate::store::NewChange) -> bool {
        change.address.is_none() || self.address == change.address
    }

    #[must_use]
    pub fn drain_handle(&self) -> Arc<ChangeDrain> {
        self.drain.clone()
    }

    #[must_use]
    pub fn with_change_wait(mut self, wait: Duration) -> Self {
        self.change_wait = wait;
        self
    }

    #[must_use]
    pub fn schema(&self, kind: Kind) -> &'static KindSchema {
        self.adapter.schema(kind)
    }

    /// Resolve a vendor ID or exact resource name.
    /// # Errors
    /// Returns an error on vendor failure, missing resource or ambiguous name.
    pub async fn resolve(&self, kind: Kind, target: &str) -> Result<Resource> {
        if let Some(resource) = self
            .adapter
            .get(kind, target)
            .await
            .map_err(|error| crate::pipeline::sanitized_error(error, &[], &[], true))?
        {
            return Ok(resource);
        }
        let candidates: Vec<_> = self
            .adapter
            .list(kind)
            .await
            .map_err(|error| crate::pipeline::sanitized_error(error, &[], &[], true))?
            .into_iter()
            .filter(|r| r.name == target)
            .collect();
        match candidates.len() {
            0 => Err(Error::NotFound(format!(
                "{} {target} not found",
                kind.as_str()
            ))),
            1 => self
                .adapter
                .get(kind, &candidates[0].id)
                .await
                .map_err(|error| crate::pipeline::sanitized_error(error, &[], &[], true))?
                .ok_or_else(|| Error::NotFound(format!("{} {target} not found", kind.as_str()))),
            _ => Err(Error::Ambiguous {
                name: target.into(),
                matches: candidates.into_iter().map(|r| (r.id, r.name)).collect(),
            }),
        }
    }

    fn unsupported(&self, op: &Operation) -> Error {
        Error::Unsupported {
            vendor: self.adapter.vendor().into(),
            operation: op.tool_name(),
        }
    }

    /// Execute a catalog operation.
    /// # Errors
    /// Returns an error if inputs are invalid, the operation is unsupported, or the read fails.
    pub async fn execute(&self, op: &Operation, req: Request) -> Result<Value> {
        validate(op, &req.inputs)?;
        if op.kind.is_some() && !self.adapter.supports(op) {
            return Err(self.unsupported(op));
        }
        match op.verb {
            Verb::List => {
                let kind = op.kind.ok_or_else(|| self.unsupported(op))?;
                let resources = self
                    .adapter
                    .list(kind)
                    .await
                    .map_err(|error| crate::pipeline::sanitized_error(error, &[], &[], true))?;
                Ok(
                    json!({"items": resources.iter().map(|r| self.resource_output(r, false)).collect::<Vec<_>>() }),
                )
            }
            Verb::Show => {
                let kind = op.kind.ok_or_else(|| self.unsupported(op))?;
                let resource = self.resolve(kind, target(&req.inputs)?).await?;
                Ok(self.resource_output(&resource, true))
            }
            Verb::Create | Verb::Update | Verb::Delete => {
                let kind = op.kind.ok_or_else(|| self.unsupported(op))?;
                let action = match op.verb {
                    Verb::Create => Action::Create,
                    Verb::Update => Action::Update,
                    _ => Action::Delete,
                };
                let patch = if action == Action::Delete {
                    Settings::new()
                } else {
                    self.adapter
                        .settings_from_inputs(kind, op.verb, &req.inputs)?
                };
                let target = if action == Action::Create {
                    None
                } else {
                    Some(self.resolve(kind, target(&req.inputs)?).await?)
                };
                Ok(json!(
                    self.change(
                        Intent {
                            operation: op.tool_name(),
                            action,
                            kind,
                            target,
                            patch,
                            inputs: json!(req.inputs),
                            undoes: None
                        },
                        &req.options,
                        req.origin
                    )
                    .await?
                ))
            }
            Verb::ConfigCheck => {
                let info = self
                    .adapter
                    .info()
                    .await
                    .map_err(|error| crate::pipeline::sanitized_error(error, &[], &[], true))?;
                Ok(json!(info))
            }
            Verb::ChangeList => self.change_list().await,
            Verb::Undo => {
                let id = parse_id(target(&req.inputs)?)?;
                Ok(json!(self.undo(id, &req.options, req.origin).await?))
            }
            Verb::ChangeShow => {
                let id = parse_id(target(&req.inputs)?)?;
                self.try_settle().await;
                let change = self
                    .store
                    .change(id)?
                    .filter(|c| c.new.scope == self.scope)
                    .ok_or_else(|| Error::NotFound(format!("change {id} not found")))?;
                let undoable = self.check_undo(&change).is_ok();
                Ok(self.change_output(change, undoable))
            }
        }
    }

    async fn change_list(&self) -> Result<Value> {
        self.try_settle().await;
        let changes = self.store.changes(&ChangeFilter {
            scope: Some(self.scope.clone()),
            limit: 100,
            kind: None,
            outcome: None,
        })?;
        let ids = changes.iter().map(|c| c.id).collect::<Vec<_>>();
        let undone = self
            .store
            .undone_ids(&self.scope, self.address.as_deref(), &ids)?;
        let items = changes
            .into_iter()
            .map(|c| {
                let undoable = self.matches_address(&c.new)
                    && Self::check_undo_record(&c).is_ok()
                    && !undone.contains(&c.id);
                self.change_output(c, undoable)
            })
            .collect::<Vec<_>>();
        Ok(json!({"items": items}))
    }

    pub(crate) fn resource_output(&self, resource: &Resource, show: bool) -> Value {
        let mut secrets = redact::Secrets::default();
        secrets.collect_resource(resource, self.schema(resource.kind));
        self.resource_output_with_secrets(resource, show, &secrets)
    }

    pub(crate) fn resource_output_with_secrets(
        &self,
        resource: &Resource,
        show: bool,
        secrets: &redact::Secrets,
    ) -> Value {
        let schema = self.schema(resource.kind);
        let mut result = json!({"id":resource.id,"name":secrets.scrub(&resource.name),"settings": secrets.settings(&resource.settings, schema)});
        if show && let Some(official) = &resource.official {
            result["official"] = json!(secrets.settings(official, schema));
        }
        result
    }

    fn change_output(&self, mut change: Change, undoable: bool) -> Value {
        let schema = self.schema(change.new.kind);
        let mut secrets = redact::Secrets::default();
        secrets.collect(&change.new.inputs, schema);
        secrets.collect(&Value::Object(change.new.requested.clone()), schema);
        for resource in [&change.new.before, &change.finish.after]
            .into_iter()
            .flatten()
        {
            secrets.collect_resource(resource, schema);
        }
        for settings in [&change.expected_before, &change.expected_after]
            .into_iter()
            .flatten()
        {
            secrets.collect(&Value::Object(settings.clone()), schema);
        }
        secrets.collect_changes(&change.finish.side_effects, schema);
        change.new.inputs = secrets.value(
            redact::without_volatile_value(&change.new.inputs, schema),
            schema,
        );
        change.new.name = secrets.scrub(&change.new.name);
        change.new.requested = secrets.settings(&change.new.requested, schema);
        for resource in [&mut change.new.before, &mut change.finish.after]
            .into_iter()
            .flatten()
        {
            resource.name = secrets.scrub(&resource.name);
            resource.settings = secrets.settings(&resource.settings, schema);
            resource.official = resource
                .official
                .as_ref()
                .map(|s| secrets.settings(s, schema));
        }
        change.finish.side_effects = secrets.changes(&change.finish.side_effects, schema);
        change.expected_before = change
            .expected_before
            .as_ref()
            .map(|s| secrets.settings(s, schema));
        change.expected_after = change
            .expected_after
            .as_ref()
            .map(|s| secrets.settings(s, schema));
        change.finish.error = change.finish.error.map(|s| secrets.scrub(&s));
        change.new.origin.reason = change.new.origin.reason.map(|s| secrets.scrub(&s));
        let mut output = json!(change);
        output["undoable"] = json!(undoable);
        output
    }
}

fn target(inputs: &Settings) -> Result<&str> {
    inputs
        .get("target")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Usage("missing target".into()))
}

fn validate(op: &Operation, inputs: &Settings) -> Result<()> {
    let schema = op.input_schema();
    for (name, value) in inputs {
        let expected = schema["properties"]
            .get(name)
            .ok_or_else(|| Error::Usage(format!("unknown input {name}")))?;
        let valid = match expected["type"].as_str() {
            Some("string") => value.is_string(),
            Some("integer") => value.is_i64() || value.is_u64(),
            Some("boolean") => value.is_boolean(),
            Some("object") => value.is_object(),
            _ => false,
        };
        if !valid {
            return Err(Error::Usage(format!("invalid type for input {name}")));
        }
    }
    for input in op.inputs.iter().filter(|i| i.required) {
        if !inputs.contains_key(input.name) {
            return Err(Error::Usage(format!("missing input {}", input.name)));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        catalog::find,
        model::Resource,
        store::{DbKey, Interface},
        testing::FakeAdapter,
    };
    use serde_json::json;

    fn resource(id: &str, name: &str) -> Resource {
        Resource {
            kind: Kind::Networks,
            id: id.into(),
            name: name.into(),
            settings: Settings::new(),
            official: None,
        }
    }

    fn engine(resources: Vec<Resource>) -> (Engine, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &DbKey::from_bytes([9; 32])).unwrap();
        let scope = Scope {
            controller: "test".into(),
            site: "test".into(),
        };
        (
            Engine::new(
                scope,
                Arc::new(FakeAdapter::new(resources)),
                Arc::new(store),
            ),
            dir,
        )
    }

    fn request(inputs: Value) -> Request {
        let Value::Object(inputs) = inputs else {
            panic!("expected object inputs");
        };
        Request {
            inputs,
            options: ChangeOptions::default(),
            origin: Origin {
                interface: Interface::Cli,
                os_user: "tester".into(),
                pid: 1,
                client: None,
                actor: None,
                reason: None,
            },
        }
    }

    #[tokio::test]
    async fn list_and_config_check_withhold_controller_text() {
        let (mut engine, _dir) = engine(vec![]);
        let fake = Arc::new(FakeAdapter::new(vec![]));
        engine.adapter = fake.clone();
        for tool in ["networks_list", "config_check"] {
            fake.fail_next(crate::error::VendorError::new(
                crate::error::Delivery::NotSent,
                "invented private text",
            ));
            let error = engine
                .execute(find(tool).unwrap(), request(json!({})))
                .await
                .unwrap_err();
            assert!(error.to_string().contains("controller message withheld"));
            assert!(!error.to_string().contains("invented private text"));
            fake.fail_next(crate::error::VendorError::netman(
                crate::error::Delivery::NotSent,
                "local diagnosis",
            ));
            let error = engine
                .execute(find(tool).unwrap(), request(json!({})))
                .await
                .unwrap_err();
            assert!(error.to_string().contains("local diagnosis"));
        }
    }

    #[tokio::test]
    async fn resolve_accepts_id_or_exact_name() {
        let (engine, _dir) = engine(vec![resource("a", "Alpha")]);
        for target in ["a", "Alpha"] {
            assert_eq!(
                engine.resolve(Kind::Networks, target).await.unwrap().id,
                "a"
            );
        }
        assert!(matches!(
            engine.resolve(Kind::Networks, "alpha").await,
            Err(Error::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn resolve_by_name_reads_resource_by_id() {
        let (mut engine, _dir) = engine(vec![]);
        let mut expected = resource("a", "Alpha");
        expected.official = Some(json!({"id":"a"}).as_object().unwrap().clone());
        let fake = Arc::new(FakeAdapter::new(vec![expected.clone()]));
        engine.adapter = fake.clone();

        assert_eq!(
            engine.resolve(Kind::Networks, "Alpha").await.unwrap(),
            expected
        );
        assert_eq!(*fake.calls.lock().unwrap(), ["get", "list", "get"]);
    }

    #[tokio::test]
    async fn an_id_match_wins_over_a_name_match() {
        let (engine, _dir) = engine(vec![resource("x", "Alpha"), resource("b", "x")]);
        assert_eq!(engine.resolve(Kind::Networks, "x").await.unwrap().id, "x");
    }

    #[tokio::test]
    async fn duplicate_names_are_ambiguous() {
        let (engine, _dir) = engine(vec![resource("a", "Alpha"), resource("b", "Alpha")]);
        let Err(Error::Ambiguous { name, matches }) = engine.resolve(Kind::Networks, "Alpha").await
        else {
            panic!("expected ambiguity");
        };
        assert_eq!(name, "Alpha");
        assert_eq!(matches.len(), 2);
        assert!(matches.contains(&("a".into(), "Alpha".into())));
        assert!(matches.contains(&("b".into(), "Alpha".into())));
    }

    #[tokio::test]
    async fn output_hides_secrets_and_live_status() {
        let mut r = resource("a", "Alpha");
        r.settings = json!({"secret":"invented-secret", "stat_rx":42, "nested":[{"secret":"nested-secret"}]}).as_object().unwrap().clone();
        r.official = Some(json!({"secret":"official-secret", "nested":[{"secret":"official-nested-secret"}], "stat_rx":42}).as_object().unwrap().clone());
        let (engine, _dir) = engine(vec![r]);
        let output = engine
            .execute(
                find("networks_show").unwrap(),
                request(json!({"target":"a"})),
            )
            .await
            .unwrap();
        assert_eq!(output["settings"]["secret"], "[redacted]");
        assert_eq!(output["settings"]["nested"][0]["secret"], "[redacted]");
        assert_eq!(output["official"]["secret"], "[redacted]");
        assert_eq!(output["official"]["nested"][0]["secret"], "[redacted]");
        for secret in [
            "invented-secret",
            "nested-secret",
            "official-secret",
            "official-nested-secret",
        ] {
            assert!(!output.to_string().contains(secret));
        }
        assert!(output["settings"].get("stat_rx").is_none());
        assert!(output["official"].get("stat_rx").is_none());
    }

    #[tokio::test]
    async fn unsupported_operation_names_the_vendor() {
        let (mut engine, _dir) = engine(vec![]);
        let fake = Arc::new(FakeAdapter::new(vec![]));
        fake.reject_operations();
        engine.adapter = fake;
        let error = engine
            .execute(
                find("networks_create").unwrap(),
                request(json!({"name":"test"})),
            )
            .await
            .unwrap_err();
        assert!(matches!(&error, Error::Unsupported { vendor, .. } if vendor == "fake"));
    }

    #[tokio::test]
    async fn unknown_input_is_a_usage_error() {
        let (engine, _dir) = engine(vec![]);
        let error = engine
            .execute(find("networks_list").unwrap(), request(json!({"vlna":3})))
            .await
            .unwrap_err();
        assert!(matches!(&error, Error::Usage(message) if message.contains("vlna")));
    }

    fn new_change(scope: Scope) -> crate::store::NewChange {
        crate::store::NewChange {
            address: None,
            scope,
            operation: "networks_update".into(),
            action: crate::store::Action::Update,
            kind: Kind::Networks,
            vendor_id: Some("a".into()),
            name: "Alpha".into(),
            inputs: json!({}),
            requested: Settings::new(),
            before: None,
            existing_ids: vec![],
            origin: request(json!({})).origin,
            forced: false,
            undoes: None,
        }
    }

    #[tokio::test]
    async fn changes_list_filters_scope_before_limit() {
        let (engine, _dir) = engine(vec![]);
        let own = engine
            .store
            .insert_pending(&new_change(engine.scope.clone()))
            .unwrap();
        for scope in [
            Scope {
                controller: "other".into(),
                site: engine.scope.site.clone(),
            },
            Scope {
                controller: engine.scope.controller.clone(),
                site: "other".into(),
            },
        ] {
            for _ in 0..101 {
                engine
                    .store
                    .insert_pending(&new_change(scope.clone()))
                    .unwrap();
            }
        }
        let result = engine
            .execute(find("changes_list").unwrap(), request(json!({})))
            .await
            .unwrap();
        let items = result["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["id"], own);
    }

    #[test]
    fn change_output_redacts_secrets_and_volatile() {
        use crate::{
            diff::FieldChange,
            store::{Finish, Outcome},
        };
        let (engine, _dir) = engine(vec![]);
        let secret = "invented-test-secret";
        let short = ["p", "in"].concat();
        let data = json!({"secret":secret,"x_short":short,"note":format!("{secret} {short} pinwheel"),"nested":{"stat_rx":4,"secret":secret},"array":[{"stat_tx":5,"secret":secret,"keep":true}]});
        let settings = data.as_object().unwrap().clone();
        let mut r = resource("a", "Alpha");
        r.settings = settings.clone();
        r.official = Some(settings.clone());
        let side_secret = ["side", "value"].join("-");
        let mut new = new_change(engine.scope.clone());
        new.inputs = data;
        new.requested = settings.clone();
        new.before = Some(r.clone());
        new.origin.reason = Some(format!("{secret} {short} {side_secret}"));
        let change = Change {
            id: 1,
            created_at: "test".into(),
            trace_id: "test".into(),
            new,
            finish: Finish {
                side_effects_unknown: None,
                outcome: Outcome::Succeeded,
                after: Some(r),
                side_effects: vec![
                    FieldChange {
                        path: "secret".into(),
                        before: Some(json!(secret)),
                        after: Some(json!(secret)),
                    },
                    FieldChange {
                        path: "nested".into(),
                        before: Some(json!([{"secret":secret,"stat_rx":1}])),
                        after: Some(json!([{"secret":secret,"stat_rx":2}])),
                    },
                    FieldChange {
                        path: "x_side".into(),
                        before: Some(json!(side_secret)),
                        after: None,
                    },
                    FieldChange {
                        path: "note".into(),
                        before: Some(json!(format!("{side_secret} {short} pinwheel"))),
                        after: None,
                    },
                ],
                error: Some(format!("{secret} {short} {side_secret}")),
            },
            state_only: false,
            settled_late: Some(false),
            matched_by_name: false,
            expected_before: Some(settings.clone()),
            expected_after: Some(settings),
        };
        let output = engine.change_output(change, true);
        for pointer in [
            "/new/inputs",
            "/new/requested",
            "/new/before/settings",
            "/new/before/official",
            "/finish/after/settings",
            "/finish/after/official",
            "/expected_before",
            "/expected_after",
        ] {
            let field = output.pointer(pointer).unwrap();
            assert_eq!(field["secret"], "[redacted]");
            assert_eq!(field["note"], "[redacted] [redacted] pinwheel");
            assert_eq!(field["nested"]["secret"], "[redacted]");
            assert_eq!(field["array"][0]["secret"], "[redacted]");
            assert_eq!(field["array"][0]["keep"], true);
            assert!(field["nested"].get("stat_rx").is_none(), "{pointer}");
            assert!(field["array"][0].get("stat_tx").is_none(), "{pointer}");
        }
        for side in ["before", "after"] {
            assert_eq!(output["finish"]["side_effects"][0][side][0], "[redacted]");
            let nested = &output["finish"]["side_effects"][1][side][0][0];
            assert_eq!(nested["secret"], "[redacted]");
            assert!(nested.get("stat_rx").is_none());
        }
        assert_eq!(
            output["finish"]["error"],
            "[redacted] [redacted] [redacted]"
        );
        assert_eq!(
            output["new"]["origin"]["reason"],
            "[redacted] [redacted] [redacted]"
        );
        assert_eq!(
            output["finish"]["side_effects"][3]["before"][0],
            "[redacted] [redacted] pinwheel"
        );
        assert!(!output.to_string().contains(secret));
        assert!(!output.to_string().contains(&side_secret));
    }

    #[tokio::test]
    async fn changes_show_rejects_other_scope() {
        let (engine, _dir) = engine(vec![]);
        let scope = Scope {
            controller: engine.scope.controller.clone(),
            site: "other".into(),
        };
        let id = engine.store.insert_pending(&new_change(scope)).unwrap();
        let error = engine
            .execute(
                find("changes_show").unwrap(),
                request(json!({"target": crate::store::format_id(id)})),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, Error::NotFound(_)));
    }

    #[tokio::test]
    async fn config_check_returns_controller_info() {
        let (engine, _dir) = engine(vec![]);
        let result = engine
            .execute(find("config_check").unwrap(), request(json!({})))
            .await
            .unwrap();
        assert_eq!(result, json!({"version":"test","site_id":"test"}));
    }

    #[tokio::test]
    async fn missing_target_and_bad_type_are_usage_errors() {
        let (engine, _dir) = engine(vec![]);
        for inputs in [json!({}), json!({"target":42})] {
            let error = engine
                .execute(find("networks_show").unwrap(), request(inputs))
                .await
                .unwrap_err();
            assert!(matches!(error, Error::Usage(message) if message.contains("target")));
        }
    }

    #[tokio::test]
    async fn unsupported_read_names_vendor() {
        let (mut engine, _dir) = engine(vec![]);
        let fake = Arc::new(FakeAdapter::new(vec![]));
        fake.reject_operations();
        engine.adapter = fake.clone();
        let error = engine
            .execute(find("networks_list").unwrap(), request(json!({})))
            .await
            .unwrap_err();
        assert!(
            matches!(error, Error::Unsupported { vendor, operation } if vendor == "fake" && operation == "networks_list")
        );
        assert!(fake.calls.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod pipeline_tests;
