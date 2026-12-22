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
    pub changes: Vec<FieldChange>,
    pub side_effects: Vec<FieldChange>,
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
fn collect_secrets(value: &Value, schema: &KindSchema, secret: bool, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, v) in map {
                collect_secrets(v, schema, secret || matches(schema.secret, key), out);
            }
        }
        Value::Array(items) => {
            for v in items {
                collect_secrets(v, schema, secret, out);
            }
        }
        Value::String(s) if secret && !s.is_empty() => out.push(s.clone()),
        Value::Number(_) | Value::Bool(_) if secret => out.push(value.to_string()),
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
        v if secrets.contains(&v.to_string()) => Value::String(redact::REDACTED.into()),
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
fn effects(c: &NewChange, after: Option<&Resource>, schema: &KindSchema) -> Vec<FieldChange> {
    match (&c.before, after) {
        (Some(before), Some(after)) => diff(&before.settings, &after.settings, schema)
            .into_iter()
            .filter(|d| !c.requested.contains_key(&d.path))
            .collect(),
        _ => vec![],
    }
}
fn unknown(id: i64) -> Error {
    Error::OutcomeUnknown {
        change_id: format_id(id),
    }
}
fn result_not_stored(id: i64) -> Error {
    Error::ResultNotStored {
        change_id: format_id(id),
    }
}
fn sanitized_error(mut e: VendorError, secrets: &[String]) -> Error {
    e.message = scrub(e.message, secrets);
    Error::Vendor(e)
}

impl Engine {
    #[must_use]
    pub fn with_settle_delay(mut self, delay: Duration) -> Self {
        self.settle_delay = delay;
        self
    }

    async fn lock_change(&self) -> Result<tokio::sync::MutexGuard<'_, ()>> {
        tokio::time::timeout(self.change_wait, self.change_lock.lock())
            .await
            .map_err(|_| Error::LockTimeout {
                controller: self.scope.controller.clone(),
            })
    }

    /// Resolve unsettled changes by reading the controller.
    /// # Errors
    /// Returns an error if locking, storage, or controller access fails.
    pub async fn settle(&self) -> Result<Vec<String>> {
        let _lock = self.lock_change().await?;
        self.settle_locked().await
    }

    async fn settle_locked(&self) -> Result<Vec<String>> {
        let mut settled = vec![];
        for c in self
            .store
            .unsettled(&self.scope.controller)?
            .into_iter()
            .rev()
            .filter(|c| c.new.scope == self.scope)
        {
            let old_enough = chrono::DateTime::parse_from_rfc3339(&c.created_at)
                .ok()
                .and_then(|t| chrono::Utc::now().signed_duration_since(t).to_std().ok())
                .is_some_and(|age| age >= self.settle_delay);
            let (outcome, after) = self.observe(&c.new, old_enough).await.map_err(|_| {
                Error::Vendor(VendorError {
                    message: "could not read unsettled change".into(),
                    delivery: Delivery::NotSent,
                })
            })?;
            if outcome == Outcome::Unknown {
                if c.finish.outcome == Outcome::Pending {
                    self.store.finish(
                        c.id,
                        &Finish {
                            outcome,
                            after: None,
                            side_effects: vec![],
                            error: None,
                        },
                    )?;
                }
                continue;
            }
            let side_effects = effects(&c.new, after.as_ref(), self.schema(c.new.kind));
            self.store.finish(
                c.id,
                &Finish {
                    outcome,
                    after,
                    side_effects,
                    error: c.finish.error,
                },
            )?;
            settled.push(format_id(c.id));
        }
        Ok(settled)
    }

    async fn observe(
        &self,
        c: &NewChange,
        allow_failed: bool,
    ) -> std::result::Result<(Outcome, Option<Resource>), VendorError> {
        let (success, failed, after) = if c.action == Action::Create {
            let mut found = self
                .adapter
                .list(c.kind)
                .await?
                .into_iter()
                .filter(|r| r.name == c.name && !c.existing_ids.contains(&r.id));
            let first = found.next();
            let unique = first.is_some() && found.next().is_none();
            (unique, first.is_none(), if unique { first } else { None })
        } else {
            let after = self
                .adapter
                .get(c.kind, c.vendor_id.as_deref().unwrap_or_default())
                .await?;
            let success = if c.action == Action::Delete {
                after.is_none()
            } else {
                after
                    .as_ref()
                    .is_some_and(|r| matching(&r.settings, &c.requested))
            };
            let failed = match (&c.before, &after) {
                (Some(before), Some(after)) if c.action == Action::Update => c
                    .requested
                    .keys()
                    .all(|k| match (before.settings.get(k), after.settings.get(k)) {
                        (Some(a), Some(b)) => same(a, b),
                        (None, None) => true,
                        _ => false,
                    }),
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
            after,
        ))
    }

    // Task 12 connects the pipeline to catalog writes.
    // Keep the ordered transaction steps together until the catalog connects them.
    #[allow(dead_code, clippy::too_many_lines)]
    pub(crate) async fn change(
        &self,
        i: Intent,
        o: &ChangeOptions,
        origin: Origin,
    ) -> Result<ChangeResult> {
        validate_patch(&Value::Object(i.patch.clone()), "settings")?;
        if i.action != Action::Create && i.target.is_none() {
            return Err(Error::Usage("missing target".into()));
        }
        let _lock = if o.dry_run {
            None
        } else {
            Some(self.lock_change().await?)
        };
        if !o.dry_run {
            self.settle_locked().await?;
        }
        let schema = self.schema(i.kind);
        let mut secrets = vec![];
        collect_secrets(&Value::Object(i.patch.clone()), schema, false, &mut secrets);
        if let Some(target) = &i.target {
            collect_secrets(
                &Value::Object(target.settings.clone()),
                schema,
                false,
                &mut secrets,
            );
        }
        let before = if let Some(target) = &i.target {
            Some(
                self.adapter
                    .get(i.kind, &target.id)
                    .await
                    .map_err(|e| sanitized_error(e, &secrets))?
                    .ok_or_else(|| Error::NotFound("target no longer exists".into()))?,
            )
        } else {
            None
        };
        let empty = Settings::new();
        let live = before.as_ref().map_or(&empty, |r| &r.settings);
        collect_secrets(&Value::Object(live.clone()), schema, false, &mut secrets);
        if let Some(official) = before.as_ref().and_then(|r| r.official.as_ref()) {
            collect_secrets(
                &Value::Object(official.clone()),
                schema,
                false,
                &mut secrets,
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
        let send_patch: Settings = i
            .patch
            .iter()
            .filter(|(key, value)| {
                i.action != Action::Update
                    || !live.get(*key).is_some_and(|actual| same(actual, value))
            })
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        let mut result = ChangeResult {
            change_id: None,
            status: Status::NoChange,
            resource: before
                .as_ref()
                .map(|r| scrub_value(self.resource_output(r, true), schema, &secrets)),
            changes,
            side_effects: vec![],
            warnings: vec![],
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
            scope: self.scope.clone(),
            operation: i.operation,
            action: i.action,
            kind: i.kind,
            vendor_id: before.as_ref().map(|r| r.id.clone()),
            name,
            inputs: scrub_value(i.inputs, schema, &secrets),
            requested: i.patch,
            before,
            existing_ids: vec![],
            origin,
            forced: o.force,
            undoes: i.undoes,
        };
        if c.action == Action::Update && result.changes.is_empty() {
            if let Some(id) = &c.vendor_id
                && let Some(expected) = self.store.expected(&self.scope, c.kind, id)?
                && expected
                    .settings
                    .as_ref()
                    .is_none_or(|settings| !matching(settings, &c.requested))
            {
                let mut settings = expected.settings.unwrap_or(planned);
                settings.extend(c.requested.clone());
                if !o.dry_run {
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
        match self
            .adapter
            .guard(&Planned {
                action: c.action,
                kind: c.kind,
                current: c.before.as_ref(),
                patch: &send_patch,
            })
            .await
            .map_err(|e| sanitized_error(e, &secrets))?
        {
            GuardFinding::Safe => {}
            GuardFinding::Risky(reasons) => {
                let reasons: Vec<_> = reasons.into_iter().map(|r| scrub(r, &secrets)).collect();
                if !o.force && !o.dry_run {
                    return Err(Error::Refused { reasons });
                }
                result.warnings.extend(reasons);
            }
            GuardFinding::PathUnknown(reason) => result.warnings.push(scrub(reason, &secrets)),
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
                .map_err(|e| sanitized_error(e, &secrets))?
                .into_iter()
                .map(|r| r.id)
                .collect();
        }
        let id = self.store.insert_pending(&c)?;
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
        let (outcome, after, error, vendor_id) = match sent {
            Ok(vendor_id) => {
                let read = self
                    .adapter
                    .get(
                        c.kind,
                        vendor_id
                            .as_deref()
                            .or(c.vendor_id.as_deref())
                            .unwrap_or_default(),
                    )
                    .await;
                let after = if let Ok(after) = read {
                    after
                } else {
                    result
                        .warnings
                        .push("Read-back failed; side effects are unknown".into());
                    None
                };
                (Outcome::Succeeded, after, None, vendor_id)
            }
            Err(mut error) => {
                error.message = scrub(error.message, &secrets);
                if error.delivery != Delivery::Unknown {
                    self.store
                        .finish(
                            id,
                            &Finish {
                                outcome: Outcome::Failed,
                                after: None,
                                side_effects: vec![],
                                error: Some(error.message.clone()),
                            },
                        )
                        .map_err(|_| result_not_stored(id))?;
                    return Err(Error::Vendor(error));
                }
                let (outcome, after) = self
                    .observe(&c, false)
                    .await
                    .unwrap_or((Outcome::Unknown, None));
                (outcome, after, Some(error.message), None)
            }
        };
        let side_effects = effects(&c, after.as_ref(), schema);
        if let Some(after) = &after {
            for (key, value) in &c.requested {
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
            .finish_with_vendor_id(
                id,
                &Finish {
                    outcome,
                    after: after.clone(),
                    side_effects: side_effects.clone(),
                    error,
                },
                vendor_id.as_deref(),
            )
            .map_err(|_| result_not_stored(id))?;
        if outcome != Outcome::Succeeded {
            return Err(unknown(id));
        }
        result.change_id = Some(format_id(id));
        result.status = Status::Changed;
        result.resource = after
            .as_ref()
            .map(|r| scrub_value(self.resource_output(r, true), schema, &secrets));
        result.side_effects = visible_changes(&side_effects, schema, &secrets);
        result.undoable = true;
        Ok(result)
    }
}
