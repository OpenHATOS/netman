use crate::{
    adapter::{GuardFinding, Planned},
    diff::{FieldChange, diff, same},
    engine::{ChangeOptions, Engine},
    error::{Delivery, Error, Result, VendorError},
    model::{Kind, KindSchema, Resource, Settings, matches},
    redact,
    store::{Action, Finish, NewChange, Origin, Outcome, format_id},
};
use serde::Serialize;
use serde_json::Value;
use std::{fmt, time::Duration};

pub struct Intent {
    pub operation: String,
    pub action: Action,
    pub kind: Kind,
    pub target: Option<Resource>,
    pub patch: Settings,
    pub inputs: Value,
    pub undoes: Option<i64>,
}

#[derive(Serialize)]
pub struct ChangeResult {
    pub change_id: Option<String>,
    pub status: Status,
    pub resource: Option<Value>,
    pub resource_id: Option<String>,
    pub changes: Vec<FieldChange>,
    pub side_effects: Vec<FieldChange>,
    /// Differences in the official record, including requested changes under their official names.
    pub official_changes: Vec<FieldChange>,
    pub side_effects_unknown: bool,
    pub warnings: Vec<String>,
    pub undoable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Changed,
    NoChange,
    StateUpdated,
    DryRun,
}

impl fmt::Debug for Intent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Intent")
            .field("action", &self.action)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}
impl fmt::Debug for ChangeResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangeResult")
            .field("change_id", &self.change_id)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

fn validate_patch(value: &Value, path: &str) -> Result<()> {
    match value {
        Value::String(s) if s == redact::REDACTED => {
            return Err(Error::Usage(format!("redacted value in {path}")));
        }
        Value::Object(map) => {
            for (key, value) in map {
                validate_patch(value, &format!("{path}.{key}"))?;
            }
        }
        Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                validate_patch(value, &format!("{path}[{index}]"))?;
            }
        }
        _ => {}
    }
    Ok(())
}
fn collect_secrets(
    value: &Value,
    schema: &KindSchema,
    secret: bool,
    out: &mut Vec<String>,
    short: bool,
) {
    match value {
        Value::Object(map) => {
            for (key, v) in map {
                collect_secrets(v, schema, secret || matches(schema.secret, key), out, short);
            }
        }
        Value::Array(items) => {
            for v in items {
                collect_secrets(v, schema, secret, out, short);
            }
        }
        Value::String(s) if secret && !s.is_empty() && (s.chars().count() < 6) == short => {
            out.push(s.clone());
        }
        _ => {}
    }
}
fn scrub(mut text: String, secrets: &[String]) -> String {
    for secret in secrets {
        text = text.replace(secret, redact::REDACTED);
    }
    text
}
fn scrub_value(value: Value, schema: &KindSchema, secrets: &[String]) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| {
                    let value = if matches(schema.secret, &k) {
                        Value::String(redact::REDACTED.into())
                    } else {
                        scrub_value(v, schema, secrets)
                    };
                    (k, value)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|v| scrub_value(v, schema, secrets))
                .collect(),
        ),
        Value::String(s) => Value::String(scrub(s, secrets)),
        v => v,
    }
}
fn visible_changes(
    changes: &[FieldChange],
    schema: &KindSchema,
    secrets: &[String],
) -> Vec<FieldChange> {
    redact::changes(changes, schema)
        .into_iter()
        .map(|mut change| {
            change.before = change.before.map(|v| scrub_value(v, schema, secrets));
            change.after = change.after.map(|v| scrub_value(v, schema, secrets));
            change
        })
        .collect()
}
fn matching(actual: &Settings, requested: &Settings) -> bool {
    requested
        .iter()
        .all(|(k, v)| actual.get(k).is_some_and(|a| same(a, v)))
}
fn matching_create_fields(actual: &Settings, requested: &Settings, schema: &KindSchema) -> bool {
    requested.iter().all(|(key, value)| {
        let actual = actual.get(key);
        if matches(schema.secret, key)
            && actual.is_none_or(|v| {
                v.is_null()
                    || v.as_str().is_some_and(|s| {
                        s.is_empty() || s == redact::REDACTED || s.chars().all(|ch| ch == '*')
                    })
            })
        {
            return true;
        }
        actual.is_some_and(|actual| matching_create_value(actual, value, schema))
    })
}

fn matching_create_value(actual: &Value, requested: &Value, schema: &KindSchema) -> bool {
    match (actual, requested) {
        (Value::Object(actual), Value::Object(requested)) => {
            matching_create_fields(actual, requested, schema)
        }
        (Value::Array(actual), Value::Array(requested)) => {
            actual.len() == requested.len()
                && actual
                    .iter()
                    .zip(requested)
                    .all(|(a, b)| matching_create_value(a, b, schema))
        }
        _ => same(actual, requested),
    }
}

fn sent_patch(c: &NewChange) -> Settings {
    c.requested
        .iter()
        .filter(|(key, value)| {
            c.action != Action::Update
                || !c
                    .before
                    .as_ref()
                    .and_then(|r| r.settings.get(*key))
                    .is_some_and(|actual| same(actual, value))
        })
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}
fn clean_resource(mut resource: Resource, schema: &KindSchema) -> Resource {
    resource.settings = redact::without_volatile(&resource.settings, schema);
    resource.official = resource
        .official
        .as_ref()
        .map(|s| redact::without_volatile(s, schema));
    resource
}
fn clean_patch(
    value: Value,
    schema: &KindSchema,
    removed: &mut Vec<String>,
) -> Result<Option<Value>> {
    match value {
        Value::Object(map) => {
            let was_empty = map.is_empty();
            let mut cleaned = Settings::new();
            for (key, value) in map {
                if matches(schema.volatile, &key) {
                    removed.push(key);
                } else if let Some(value) = clean_patch(value, schema, removed)? {
                    cleaned.insert(key, value);
                }
            }
            Ok((was_empty || !cleaned.is_empty()).then_some(Value::Object(cleaned)))
        }
        Value::Array(values) => {
            let mut cleaned = Vec::with_capacity(values.len());
            for value in values {
                let start = removed.len();
                let value = clean_patch(value, schema, removed)?.ok_or_else(|| {
                    Error::Usage(format!(
                        "array element contains only volatile fields: {}",
                        removed[start..].join(", ")
                    ))
                })?;
                cleaned.push(value);
            }
            Ok(Some(Value::Array(cleaned)))
        }
        v => Ok(Some(v)),
    }
}
fn clean_settings(patch: &mut Settings, schema: &KindSchema) -> Result<()> {
    let mut removed = vec![];
    let cleaned = clean_patch(Value::Object(std::mem::take(patch)), schema, &mut removed)?;
    *patch = cleaned
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    if patch.is_empty() && !removed.is_empty() {
        return Err(Error::Usage(format!(
            "volatile fields: {}",
            removed.join(", ")
        )));
    }
    Ok(())
}
fn effects(c: &NewChange, after: Option<&Resource>, schema: &KindSchema) -> Vec<FieldChange> {
    let patch = sent_patch(c);
    match (&c.before, after) {
        (Some(before), Some(after)) => diff(&before.settings, &after.settings, schema)
            .into_iter()
            .filter(|d| !patch.contains_key(&d.path))
            .collect(),
        _ => vec![],
    }
}
fn unknown(id: i64, warnings: Vec<String>) -> Error {
    Error::OutcomeUnknown {
        change_id: format_id(id),
        warnings,
    }
}
fn result_not_stored(id: i64) -> Error {
    Error::ResultNotStored {
        change_id: format_id(id),
    }
}
fn vendor_message(message: String, secrets: &[String], short: &[String]) -> String {
    // A short string is only sensitive when it appears as a whole word.
    if short.iter().any(|secret| {
        message.match_indices(secret).any(|(start, matched)| {
            let word = |ch: char| ch.is_alphanumeric() || ch == '_';
            !message[..start].chars().next_back().is_some_and(word)
                && !message[start + matched.len()..]
                    .chars()
                    .next()
                    .is_some_and(word)
        })
    }) {
        "Vendor message redacted".into()
    } else {
        scrub(message, secrets)
    }
}
pub(crate) fn sanitized_error(
    mut e: VendorError,
    secrets: &[String],
    short: &[String],
    detail_missing: bool,
) -> Error {
    sanitize_vendor_message(&mut e, secrets, short, detail_missing);
    Error::Vendor(e)
}

fn sanitize_vendor_message(
    error: &mut VendorError,
    secrets: &[String],
    short: &[String],
    detail_missing: bool,
) {
    if detail_missing {
        error.withhold_controller_text();
    }
    error.message = vendor_message(std::mem::take(&mut error.message), secrets, short);
}

#[derive(Debug, Default)]
pub struct SettleResult {
    pub settled: Vec<String>,
    pub warnings: Vec<String>,
    nonblocking: Vec<i64>,
}

impl Engine {
    #[must_use]
    pub fn with_settle_delay(mut self, delay: Duration) -> Self {
        self.settle_delay = delay;
        self
    }

    /// Refuse new and queued changes.
    pub fn stop_accepting(&self) {
        self.drain.stop_accepting();
    }

    /// Wait for the current change to complete, up to the supplied limit.
    pub async fn finish_current(&self, limit: Duration) -> bool {
        self.drain.finish_current(limit).await
    }

    fn is_accepting(&self) -> bool {
        *self.drain.accepting.borrow()
    }

    pub(crate) async fn try_settle(&self) {
        if let Ok(_lock) = self.drain.lock.try_lock()
            && self.is_accepting()
            && self
                .store
                .unsettled(&self.scope.controller)
                .is_ok_and(|rows| rows.iter().any(|row| row.new.scope == self.scope))
        {
            let _ = tokio::time::timeout(Duration::from_secs(2), self.settle_locked()).await;
        }
    }

    async fn lock_change(&self) -> Result<tokio::sync::MutexGuard<'_, ()>> {
        let mut accepting = self.drain.accepting.subscribe();
        let lock = tokio::select! {
            biased;
            _ = accepting.wait_for(|value| !*value) => Err(Error::Locked("engine is locking".into())),
            result = tokio::time::timeout(self.change_wait, self.drain.acquire()) => result
                .map_err(|_| Error::LockTimeout { controller: self.scope.controller.clone() }),
        }?;
        if !*accepting.borrow() {
            return Err(Error::Locked("engine is locking".into()));
        }
        Ok(lock)
    }

    /// Resolve unsettled changes by reading the controller.
    /// # Errors
    /// Returns an error if locking or storage fails.
    pub async fn settle(&self) -> Result<SettleResult> {
        let _lock = self.lock_change().await?;
        self.settle_locked().await
    }

    async fn settle_locked(&self) -> Result<SettleResult> {
        let mut result = SettleResult::default();
        for c in self
            .store
            .unsettled_for_settlement(&self.scope.controller)?
            .into_iter()
            .rev()
            .filter(|c| c.new.scope == self.scope && self.matches_address(&c.new))
        {
            let old_enough =
                is_old_enough(&c.created_at, jiff::Timestamp::now(), self.settle_delay);
            let mut matching = c.new.clone();
            matching.address.clone_from(&self.address);
            let related = self.store.related_changes(&matching)?;
            if crate::store::superseded(&c, &related) {
                if c.finish.outcome == Outcome::Pending {
                    self.store.finish(
                        c.id,
                        &Finish {
                            side_effects_unknown: None,
                            outcome: Outcome::Unknown,
                            after: None,
                            side_effects: vec![],
                            error: None,
                        },
                    )?;
                }
                result.nonblocking.push(c.id);
                result.warnings.push(format!(
                    "Earlier change {} remains unknown",
                    format_id(c.id)
                ));
                continue;
            }
            let claimed = related
                .iter()
                .filter(|other| other.id != c.id && other.new.action == Action::Create)
                .filter_map(|other| other.new.vendor_id.clone())
                .collect::<Vec<_>>();
            let Ok((outcome, after)) = self.observe(&c.new, old_enough, &claimed).await else {
                result.warnings.push(format!(
                    "Could not read unsettled change {}",
                    format_id(c.id)
                ));
                continue;
            };
            if outcome == Outcome::Unknown {
                if old_enough {
                    result.nonblocking.push(c.id);
                    result.warnings.push(format!(
                        "Earlier change {} remains unknown",
                        format_id(c.id)
                    ));
                }
                if c.finish.outcome == Outcome::Pending {
                    self.store.finish(
                        c.id,
                        &Finish {
                            side_effects_unknown: None,
                            outcome,
                            after: None,
                            side_effects: vec![],
                            error: None,
                        },
                    )?;
                }
                continue;
            }
            if self.store.finish_settled(
                c.id,
                &Finish {
                    side_effects_unknown: Some(outcome == Outcome::Succeeded),
                    outcome,
                    after,
                    side_effects: vec![],
                    error: if outcome == Outcome::Succeeded {
                        None
                    } else {
                        c.finish.error
                    },
                },
                &matching,
            )? {
                result.settled.push(format_id(c.id));
            } else {
                result.nonblocking.push(c.id);
                result.warnings.push(format!(
                    "Earlier change {} remains unknown",
                    format_id(c.id)
                ));
            }
        }
        Ok(result)
    }
    async fn observe(
        &self,
        c: &NewChange,
        allow_failed: bool,
        claimed: &[String],
    ) -> std::result::Result<(Outcome, Option<Resource>), VendorError> {
        let patch = sent_patch(c);
        let (success, failed, after) = if c.action == Action::Create && c.vendor_id.is_none() {
            let mut found = self
                .adapter
                .list(c.kind)
                .await?
                .into_iter()
                .filter(|r| r.name == c.name && !c.existing_ids.contains(&r.id));
            let first = found.next();
            let confirmed = first.as_ref().is_some_and(|resource| {
                self.adapter.has_create_id(resource)
                    && !claimed.contains(&resource.id)
                    && matching_create_fields(&resource.settings, &patch, self.schema(c.kind))
            }) && found.next().is_none();
            (
                confirmed,
                first.is_none(),
                if confirmed { first } else { None },
            )
        } else {
            let after = self
                .adapter
                .get_for_write(c.kind, c.vendor_id.as_deref().unwrap_or_default())
                .await?;
            let after = after.map(|r| clean_resource(r, self.schema(c.kind)));
            let success = if c.action == Action::Delete {
                after.is_none()
            } else if c.action == Action::Create {
                after
                    .as_ref()
                    .is_some_and(|r| Some(r.id.as_str()) == c.vendor_id.as_deref())
            } else {
                after
                    .as_ref()
                    .is_some_and(|r| matching(&r.settings, &patch))
            };
            let failed = match (&c.before, &after) {
                (_, None) if c.action == Action::Create => true,
                (Some(before), Some(after)) if c.action == Action::Update => {
                    patch
                        .keys()
                        .all(|k| match (before.settings.get(k), after.settings.get(k)) {
                            (Some(a), Some(b)) => same(a, b),
                            (None, None) => true,
                            _ => false,
                        })
                }
                (Some(before), Some(after)) => before.settings == after.settings,
                _ => false,
            };
            (success, failed, after)
        };
        Ok((
            if success {
                Outcome::Succeeded
            } else if failed && allow_failed {
                Outcome::Failed
            } else {
                Outcome::Unknown
            },
            after.map(|r| clean_resource(r, self.schema(c.kind))),
        ))
    }

    pub(crate) async fn change(
        &self,
        i: Intent,
        o: &ChangeOptions,
        origin: Origin,
    ) -> Result<ChangeResult> {
        if !self.is_accepting() {
            return Err(Error::Locked("engine is locking".into()));
        }
        let engine = self.clone();
        let options = o.clone();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let sent_id = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(0));
        let worker_id = sent_id.clone();
        self.drain.spawn(async move {
            let result = engine.run_change(i, &options, origin, &worker_id).await;
            let _ = sender.send(result);
        })?;
        receiver.await.map_err(|_| {
            let id = sent_id.load(std::sync::atomic::Ordering::Relaxed);
            if id != 0 {
                unknown(id, vec![])
            } else if self.is_accepting() {
                Error::Storage("change worker failed".into())
            } else {
                Error::Locked("engine is locking".into())
            }
        })?
    }

    // Keep the ordered transaction steps together.
    #[allow(clippy::too_many_lines)]
    async fn run_change(
        &self,
        mut i: Intent,
        o: &ChangeOptions,
        origin: Origin,
        sent_id: &std::sync::atomic::AtomicI64,
    ) -> Result<ChangeResult> {
        if !self.is_accepting() {
            return Err(Error::Locked("engine is locking".into()));
        }
        validate_patch(&Value::Object(i.patch.clone()), "settings")?;
        if i.undoes.is_none() && i.action != Action::Create && i.target.is_none() {
            return Err(Error::Usage("missing target".into()));
        }
        let _lock = if o.dry_run && i.undoes.is_none() {
            None
        } else {
            Some(self.lock_change().await?)
        };
        let schema = self.schema(i.kind);
        clean_settings(&mut i.patch, schema)?;
        let settled = if o.dry_run {
            SettleResult::default()
        } else {
            self.settle_locked().await?
        };
        let mut warnings = settled.warnings;
        // Recheck history under the same lock as the live read and send.
        let undo = i.undoes.map(|id| self.undo_record(id)).transpose()?;
        if let Some(c) = &undo {
            self.check_undo(c)?;
            if c.finish.side_effects_unknown == Some(true) {
                warnings.push("Side effects of this change were never checked; undo restores only the requested settings".into());
            }
            i = crate::undo::undo_intent(c);
            if !c.state_only && i.action == Action::Create {
                i.patch = self.undo_create_patch(c, &mut warnings).await?;
                validate_patch(&Value::Object(i.patch.clone()), "settings")?;
                clean_settings(&mut i.patch, schema)?;
            }
        }
        if !o.dry_run {
            for old in self
                .store
                .unsettled(&self.scope.controller)?
                .into_iter()
                .filter(|old| {
                    old.new.scope == self.scope
                        && self.matches_address(&old.new)
                        && old.new.kind == i.kind
                })
            {
                let name = i
                    .target
                    .as_ref()
                    .map(|r| r.name.as_str())
                    .or_else(|| i.patch.get("name").and_then(Value::as_str));
                let same_target =
                    i.target.as_ref().is_some_and(|target| {
                        old.new.vendor_id.as_deref() == Some(target.id.as_str())
                    }) || ((i.action == Action::Create || old.new.action == Action::Create)
                        && name == Some(old.new.name.as_str()));
                if same_target && !settled.nonblocking.contains(&old.id) {
                    let change_id = format_id(old.id);
                    if !o.force {
                        return Err(Error::Unsettled { change_id });
                    }
                    warnings.push(format!("Earlier change {change_id} is unsettled"));
                }
            }
        }
        if let Some(c) = undo.as_ref().filter(|c| c.state_only) {
            return self.undo_expected(c, o, origin, warnings);
        }
        let mut secrets = vec![];
        let mut short = vec![];
        collect_secrets(
            &Value::Object(i.patch.clone()),
            schema,
            false,
            &mut short,
            true,
        );
        collect_secrets(
            &Value::Object(i.patch.clone()),
            schema,
            false,
            &mut secrets,
            false,
        );
        if let Some(c) = &undo {
            for resource in [&c.new.before, &c.finish.after].into_iter().flatten() {
                collect_secrets(
                    &Value::Object(resource.settings.clone()),
                    schema,
                    false,
                    &mut secrets,
                    false,
                );
                collect_secrets(
                    &Value::Object(resource.settings.clone()),
                    schema,
                    false,
                    &mut short,
                    true,
                );
            }
        }
        if let Some(target) = &i.target {
            collect_secrets(
                &Value::Object(target.settings.clone()),
                schema,
                false,
                &mut secrets,
                false,
            );
        }
        let before = if let Some(target) = &i.target {
            let found = self
                .adapter
                .get(i.kind, &target.id)
                .await
                .map_err(|e| {
                    sanitized_error(
                        e,
                        &secrets,
                        &short,
                        self.adapter.expects_official_detail(target),
                    )
                })?
                .map(|r| clean_resource(r, schema));
            if found.is_none() {
                if undo
                    .as_ref()
                    .is_some_and(|c| c.new.action == Action::Create)
                {
                    warnings.push("Created resource is already gone".into());
                    return Ok(crate::undo::no_change(warnings, Some(target.id.clone())));
                }
                return Err(Error::NotFound("target no longer exists".into()));
            }
            found
        } else {
            None
        };
        if let Some(c) = &undo
            && let Some(live) = &before
        {
            // Use the freshly read resource, never the snapshot in the undo intent.
            i.patch = self.undo_live_patch(c, live, o, &mut warnings)?;
            if i.action == Action::Update && i.patch.is_empty() {
                return Ok(crate::undo::no_change(warnings, Some(live.id.clone())));
            }
            validate_patch(&Value::Object(i.patch.clone()), "settings")?;
            clean_settings(&mut i.patch, schema)?;
            collect_secrets(
                &Value::Object(i.patch.clone()),
                schema,
                false,
                &mut secrets,
                false,
            );
            collect_secrets(
                &Value::Object(i.patch.clone()),
                schema,
                false,
                &mut short,
                true,
            );
        }
        let detail_missing = before.as_ref().is_some_and(|resource| {
            resource.official.is_none() && self.adapter.expects_official_detail(resource)
        });
        let empty = Settings::new();
        let live = before.as_ref().map_or(&empty, |r| &r.settings);
        collect_secrets(
            &Value::Object(live.clone()),
            schema,
            false,
            &mut secrets,
            false,
        );
        collect_secrets(
            &Value::Object(live.clone()),
            schema,
            false,
            &mut short,
            true,
        );
        if let Some(official) = before.as_ref().and_then(|r| r.official.as_ref()) {
            collect_secrets(
                &Value::Object(official.clone()),
                schema,
                false,
                &mut short,
                true,
            );
            collect_secrets(
                &Value::Object(official.clone()),
                schema,
                false,
                &mut secrets,
                false,
            );
        }
        secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        secrets.dedup();
        let mut planned = live.clone();
        if i.action == Action::Delete {
            planned.clear();
        } else {
            planned.extend(i.patch.clone());
        }
        let changes = visible_changes(&diff(live, &planned, schema), schema, &secrets);
        let mut result = ChangeResult {
            change_id: None,
            status: Status::NoChange,
            resource_id: before.as_ref().map(|r| r.id.clone()),
            resource: before
                .as_ref()
                .map(|r| scrub_value(self.resource_output(r, true), schema, &secrets)),
            changes,
            side_effects: vec![],
            official_changes: vec![],
            side_effects_unknown: false,
            warnings,
            undoable: false,
        };
        let name = i
            .patch
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| before.as_ref().map(|r| r.name.clone()))
            .unwrap_or_default();
        let mut c = NewChange {
            address: self.address.clone(),
            scope: self.scope.clone(),
            operation: i.operation,
            action: i.action,
            kind: i.kind,
            vendor_id: before.as_ref().map(|r| r.id.clone()),
            name,
            inputs: scrub_value(
                redact::without_volatile_value(&i.inputs, schema),
                schema,
                &secrets,
            ),
            requested: i.patch,
            before,
            existing_ids: vec![],
            origin,
            forced: o.force,
            undoes: i.undoes,
        };
        if c.action == Action::Update
            && let Some(current) = &c.before
        {
            self.adapter.validate_update(current, &c.requested)?;
        }
        let send_patch = sent_patch(&c);
        let guard = self
            .adapter
            .guard(&Planned {
                action: c.action,
                kind: c.kind,
                current: c.before.as_ref(),
                patch: &send_patch,
            })
            .await
            .map_err(|e| sanitized_error(e, &secrets, &short, detail_missing))?;
        if c.action == Action::Update
            && send_patch.is_empty()
            && !matches!(guard, GuardFinding::Protected(_))
        {
            if let Some(id) = &c.vendor_id
                && let Some(expected) =
                    self.store
                        .expected_at(&self.scope, self.address.as_deref(), c.kind, id)?
                && expected
                    .settings
                    .as_ref()
                    .is_none_or(|settings| !matching(settings, &c.requested))
            {
                let mut settings = expected.settings.unwrap_or(planned);
                settings.extend(c.requested.clone());
                if !o.dry_run {
                    let _sending = self.drain.begin_send()?;
                    result.change_id =
                        Some(format_id(self.store.record_state_only(&c, &settings)?));
                    result.status = Status::StateUpdated;
                    result.undoable = true;
                }
            }
            if o.dry_run {
                result.status = Status::DryRun;
            }
            return Ok(result);
        }
        match guard {
            GuardFinding::Safe => {}
            GuardFinding::Protected(reason) => {
                return Err(Error::Protected {
                    reason: vendor_message(reason, &secrets, &short),
                });
            }
            GuardFinding::Risky(reasons) => {
                let reasons: Vec<_> = reasons
                    .into_iter()
                    .map(|r| vendor_message(r, &secrets, &short))
                    .collect();
                if !o.force && !o.dry_run {
                    return Err(Error::Refused { reasons });
                }
                result.warnings.extend(reasons);
            }
            GuardFinding::PathUnknown(reason) => {
                result
                    .warnings
                    .push(vendor_message(reason, &secrets, &short));
            }
        }
        if o.dry_run {
            result.status = Status::DryRun;
            return Ok(result);
        }
        if c.action == Action::Create {
            c.existing_ids = self
                .adapter
                .list(c.kind)
                .await
                .map_err(|e| sanitized_error(e, &secrets, &short, detail_missing))?
                .into_iter()
                .map(|r| r.id)
                .collect();
        }
        #[cfg(test)]
        self.drain.wait_send_pause(false).await;
        let _sending = self.drain.begin_send()?;
        #[cfg(test)]
        self.drain.wait_send_pause(true).await;
        let claimed = if c.action == Action::Create {
            self.store
                .related_changes(&c)?
                .into_iter()
                .filter(|other| other.new.action == Action::Create)
                .filter_map(|other| other.new.vendor_id)
                .collect::<Vec<_>>()
        } else {
            vec![]
        };
        let writer = self.store.insert_live_pending(&c)?;
        let id = writer.id;
        sent_id.store(id, std::sync::atomic::Ordering::Relaxed);
        let sent = match c.action {
            Action::Create => self.adapter.create(c.kind, &c.requested).await.map(Some),
            Action::Update => self
                .adapter
                .update(c.before.as_ref().expect("update target"), &send_patch)
                .await
                .map(|()| None),
            Action::Delete => self
                .adapter
                .delete(c.before.as_ref().expect("delete target"))
                .await
                .map(|()| None),
        };
        let mut side_effects_unknown = false;
        let (outcome, mut after, error) = match sent {
            Ok(vendor_id) => {
                if let Some(vendor_id) = vendor_id {
                    self.store
                        .record_created_id(id, &vendor_id)
                        .map_err(|_| result_not_stored(id))?;
                    c.vendor_id = Some(vendor_id);
                }
                // The owned change task completes read-back even if the caller disconnects.
                let read = self
                    .adapter
                    .get_for_write(c.kind, c.vendor_id.as_deref().unwrap_or_default())
                    .await;
                if let Ok(after) = read {
                    let after = after.map(|r| clean_resource(r, schema));
                    let warning = match (c.action, after.as_ref()) {
                        (Action::Create, None) => Some("Created resource not found"),
                        (Action::Update, None) => Some("Updated resource not found"),
                        (Action::Create, Some(resource))
                            if Some(resource.id.as_str()) != c.vendor_id.as_deref() =>
                        {
                            Some("Created resource ID did not match")
                        }
                        (Action::Delete, Some(_)) => Some("Resource still exists after delete"),
                        _ => None,
                    };
                    if let Some(warning) = warning {
                        result.warnings.push(warning.into());
                        (Outcome::Unknown, after, Some(warning.into()))
                    } else {
                        (Outcome::Succeeded, after, None)
                    }
                } else {
                    side_effects_unknown = true;
                    result
                        .warnings
                        .push("Read-back failed; side effects are unknown".into());
                    (Outcome::Succeeded, None, None)
                }
            }
            Err(mut error) => {
                sanitize_vendor_message(&mut error, &secrets, &short, detail_missing);
                if error.delivery != Delivery::Unknown {
                    self.store
                        .finish(
                            id,
                            &Finish {
                                side_effects_unknown: None,
                                outcome: Outcome::Failed,
                                after: None,
                                side_effects: vec![],
                                error: Some(error.message.clone()),
                            },
                        )
                        .map_err(|_| {
                            Error::Storage(format!(
                                "Failed result for {} could not be stored; nothing was changed",
                                format_id(id)
                            ))
                        })?;
                    return Err(Error::Vendor(error));
                }
                let (outcome, after) = self
                    .observe(&c, false, &claimed)
                    .await
                    .unwrap_or((Outcome::Unknown, None));
                if outcome != Outcome::Succeeded {
                    result.warnings.push(error.message.clone());
                }
                (
                    outcome,
                    after,
                    (outcome != Outcome::Succeeded).then_some(error.message),
                )
            }
        };
        if outcome == Outcome::Succeeded
            && c.action != Action::Delete
            && let Some(resource) = &mut after
        {
            match tokio::time::timeout(
                Duration::from_secs(10),
                self.adapter.get_official_detail(resource),
            )
            .await
            {
                Ok(Ok(Some(detail))) => {
                    resource.official = Some(redact::without_volatile(&detail, schema));
                }
                _ if self.adapter.expects_official_detail(resource) => {
                    result.warnings.push("The controller's official record could not be read after the change; differences only shown there are unknown".into());
                }
                _ => {}
            }
            if let Some(official) = &resource.official {
                collect_secrets(
                    &Value::Object(official.clone()),
                    schema,
                    false,
                    &mut secrets,
                    false,
                );
                // Longest first, so no secret is left partly visible.
                secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
                secrets.dedup();
            }
            if let (Some(before), Some(after)) = (
                c.before.as_ref().and_then(|r| r.official.as_ref()),
                resource.official.as_ref(),
            ) {
                result.official_changes =
                    visible_changes(&diff(before, after, schema), schema, &secrets);
            }
        }
        let side_effects = if outcome == Outcome::Succeeded {
            effects(&c, after.as_ref(), schema)
        } else {
            vec![]
        };
        if let Some(after) = &after {
            for (key, value) in &send_patch {
                if !after
                    .settings
                    .get(key)
                    .is_some_and(|actual| same(actual, value))
                {
                    result
                        .warnings
                        .push(format!("Requested field {key} did not take"));
                }
            }
        }
        self.store
            .finish(
                id,
                &Finish {
                    side_effects_unknown: Some(side_effects_unknown),
                    outcome,
                    after: after.clone(),
                    side_effects: side_effects.clone(),
                    error,
                },
            )
            .map_err(|_| result_not_stored(id))?;
        if outcome != Outcome::Succeeded {
            return Err(unknown(id, result.warnings));
        }
        result.change_id = Some(format_id(id));
        result.status = Status::Changed;
        result.resource_id = c
            .vendor_id
            .clone()
            .or_else(|| after.as_ref().map(|r| r.id.clone()));
        result.resource = after
            .as_ref()
            .map(|r| scrub_value(self.resource_output(r, true), schema, &secrets));
        result.side_effects_unknown = side_effects_unknown;
        result.side_effects = visible_changes(&side_effects, schema, &secrets);
        result.undoable = true;
        Ok(result)
    }
}

/// Whether a change was recorded at least `delay` before `now`. An unreadable
/// time, or one in the future, is never old enough.
fn is_old_enough(created_at: &str, now: jiff::Timestamp, delay: Duration) -> bool {
    created_at
        .parse::<jiff::Timestamp>()
        .ok()
        .and_then(|t| Duration::try_from(now.duration_since(t)).ok())
        .is_some_and(|age| age >= delay)
}

#[cfg(test)]
mod age_tests {
    use super::*;

    #[test]
    fn change_age_reads_every_stored_precision() {
        let now = "2026-12-22T12:00:10Z".parse().unwrap();
        // chrono wrote 0, 3, 6 or 9 digits, depending on the value.
        for time in [
            "2026-12-22T12:00:00Z",
            "2026-12-22T12:00:00.000Z",
            "2026-12-22T11:59:59.123456Z",
            "2026-12-22T11:59:59.123456789Z",
        ] {
            assert!(is_old_enough(time, now, Duration::from_secs(10)), "{time}");
            assert!(!is_old_enough(time, now, Duration::from_secs(12)), "{time}");
        }
    }

    #[test]
    fn future_or_unreadable_change_is_not_old_enough() {
        let now = "2026-12-22T12:00:10Z".parse().unwrap();
        for time in ["2026-12-22T12:00:11Z", "not a time", ""] {
            assert!(!is_old_enough(time, now, Duration::ZERO), "{time}");
        }
    }
}
