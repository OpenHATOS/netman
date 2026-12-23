use crate::{
    diff::{FieldChange, diff, same},
    engine::{ChangeOptions, Engine},
    error::{Error, Result},
    model::{Resource, Settings, matches},
    pipeline::{ChangeResult, Intent, Status},
    redact,
    store::{Action, Change, NewChange, Origin, Outcome, format_id},
};
use serde_json::{Value, json};

fn equal(a: Option<&Value>, b: Option<&Value>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => same(a, b),
        (None, None) => true,
        _ => false,
    }
}

fn redacted(value: &Value) -> bool {
    match value {
        Value::String(s) => s == redact::REDACTED,
        Value::Array(items) => items.iter().any(redacted),
        Value::Object(map) => map.values().any(redacted),
        _ => false,
    }
}

pub(crate) fn no_change(warnings: Vec<String>, resource_id: Option<String>) -> ChangeResult {
    ChangeResult {
        change_id: None,
        status: Status::NoChange,
        resource: None,
        resource_id,
        changes: vec![],
        side_effects: vec![],
        official_changes: vec![],
        side_effects_unknown: false,
        warnings,
        undoable: false,
    }
}

pub(crate) fn undo_intent(c: &Change) -> Intent {
    Intent {
        operation: "undo".into(),
        action: match c.new.action {
            Action::Create => Action::Delete,
            Action::Update => Action::Update,
            Action::Delete => Action::Create,
        },
        kind: c.new.kind,
        target: if c.new.action == Action::Delete {
            None
        } else {
            c.finish.after.clone().or(c.new.before.clone()).or_else(|| {
                c.new.vendor_id.as_ref().map(|id| Resource {
                    kind: c.new.kind,
                    id: id.clone(),
                    name: c.new.name.clone(),
                    settings: Settings::new(),
                    official: None,
                })
            })
        },
        patch: Settings::new(),
        inputs: json!({"target":format_id(c.id)}),
        undoes: Some(c.id),
    }
}

impl Engine {
    /// Undo a successful change in the selected controller and site.
    /// # Errors
    /// Returns an error for missing, unsuccessful, already undone or conflicting changes,
    /// or if the change pipeline cannot complete the reversal.
    pub async fn undo(&self, id: i64, o: &ChangeOptions, origin: Origin) -> Result<ChangeResult> {
        let c = self.undo_record(id)?;
        self.check_undo_address(&c)?;
        let i = undo_intent(&c);
        self.change(i, o, origin).await
    }

    pub(crate) fn undo_record(&self, id: i64) -> Result<Change> {
        self.store
            .change(id)?
            .filter(|c| c.new.scope == self.scope)
            .ok_or_else(|| Error::NotFound(format!("change {} not found", format_id(id))))
    }

    fn check_undo_address(&self, c: &Change) -> Result<()> {
        if !self.matches_address(&c.new) {
            return Err(Error::Conflict {
                fields: vec![format!(
                    "change recorded at {}; current controller address is {}",
                    c.new.address.as_deref().unwrap_or_default(),
                    self.address.as_deref().unwrap_or_default()
                )],
            });
        }
        Ok(())
    }

    pub(crate) fn check_undo(&self, c: &Change) -> Result<()> {
        self.check_undo_address(c)?;
        Self::check_undo_record(c)?;
        if let Some(id) = self
            .store
            .undone_by(&self.scope, self.address.as_deref(), c.id)?
        {
            return Err(Error::Usage(format!(
                "change {} already undone by {}",
                format_id(c.id),
                format_id(id)
            )));
        }
        Ok(())
    }

    pub(crate) fn check_undo_record(c: &Change) -> Result<()> {
        if c.finish.outcome != Outcome::Succeeded {
            return Err(Error::Usage(format!(
                "change {} has outcome {:?}",
                format_id(c.id),
                c.finish.outcome
            )));
        }
        if !c.state_only && c.new.action != Action::Create && c.new.before.is_none() {
            return Err(Error::Usage("change has no recorded before state".into()));
        }
        if c.new.vendor_id.is_none()
            && (c.state_only || (c.new.action != Action::Delete && c.finish.after.is_none()))
        {
            return Err(Error::Usage("change has no recorded resource ID".into()));
        }
        Ok(())
    }

    pub(crate) async fn undo_create_patch(
        &self,
        c: &Change,
        warnings: &mut Vec<String>,
    ) -> Result<Settings> {
        let before = c.new.before.as_ref().expect("checked before state");
        let schema = self.schema(c.new.kind);
        if self
            .adapter
            .list(c.new.kind)
            .await
            .map_err(|error| {
                Error::Vendor(crate::error::VendorError::netman(
                    error.delivery,
                    "Could not check for duplicate resource",
                ))
            })?
            .iter()
            .any(|r| r.name == before.name)
        {
            return Err(Error::Conflict {
                fields: vec!["name".into()],
            });
        }
        let mut patch = Settings::new();
        for (key, value) in &before.settings {
            if matches(schema.read_only, key) || matches(schema.volatile, key) {
                continue;
            }
            if redacted(value) {
                warnings.push(format!("Cannot restore field {key}"));
            } else {
                patch.insert(key.clone(), value.clone());
            }
        }
        if !patch.contains_key("name") && before.name != redact::REDACTED {
            patch.insert("name".into(), json!(before.name));
        }
        if c.settled_late != Some(false) {
            warnings.push("Side effects are unknown".into());
        }
        warnings.push(
            "Recreated resource may have a new vendor ID; references to the old ID may need repair"
                .into(),
        );
        Ok(patch)
    }

    pub(crate) fn undo_live_patch(
        &self,
        c: &Change,
        live: &Resource,
        o: &ChangeOptions,
        warnings: &mut Vec<String>,
    ) -> Result<Settings> {
        let schema = self.schema(c.new.kind);
        let after = c.finish.after.as_ref();
        if c.new.action == Action::Create {
            if c.matched_by_name {
                warnings.push("Create was matched by name; identity cannot be confirmed".into());
            }
            let expected = after.map_or(&c.new.requested, |r| &r.settings);
            let fields = diff(expected, &live.settings, schema)
                .into_iter()
                .filter(|d| {
                    after.is_some()
                        || expected.contains_key(&d.path)
                        || !matches(schema.read_only, &d.path)
                })
                .map(|d| d.path)
                .collect::<Vec<_>>();
            if !fields.is_empty() && !o.overwrite {
                return Err(Error::Conflict { fields });
            }
            if after.is_none() {
                warnings.push("Read-back unavailable; side effects are unknown".into());
            } else if c.settled_late != Some(false) {
                warnings.push("Side effects are unknown".into());
            }
            return Ok(Settings::new());
        }
        let before = &c
            .new
            .before
            .as_ref()
            .expect("checked before state")
            .settings;
        let late = c.settled_late == Some(true) || after.is_none();
        if late || (c.settled_late.is_none() && c.finish.side_effects.is_empty()) {
            warnings.push("Side effects are unknown; restoring requested fields only".into());
        }
        let mut fields: Vec<_> = c
            .new
            .requested
            .iter()
            .filter_map(|(key, requested)| {
                let old = before.get(key);
                if equal(old, Some(requested)) {
                    return None;
                }
                let changed = if late {
                    Some(requested)
                } else {
                    after.and_then(|r| r.settings.get(key))
                };
                (!equal(old, changed)).then(|| FieldChange {
                    path: key.clone(),
                    before: old.cloned(),
                    after: changed.cloned(),
                })
            })
            .collect();
        if !late {
            fields.extend(c.finish.side_effects.clone());
        }
        let mut patch = Settings::new();
        let mut conflicts = vec![];
        for field in fields {
            let key = field.path;
            let current = live.settings.get(&key);
            if equal(current, field.before.as_ref()) {
                continue;
            }
            if !equal(current, field.after.as_ref()) {
                conflicts.push(key.clone());
            }
            if field.before.as_ref().is_some_and(redacted) {
                warnings.push(format!("Cannot restore field {key}"));
                continue;
            }
            if let Some(value) = field
                .before
                .filter(|_| !matches(schema.read_only, &key) && !matches(schema.volatile, &key))
            {
                patch.insert(key, value);
            } else {
                warnings.push(format!("Cannot restore field {key}"));
            }
        }
        conflicts.sort();
        conflicts.dedup();
        if !conflicts.is_empty() && !o.overwrite {
            return Err(Error::Conflict { fields: conflicts });
        }
        Ok(patch)
    }

    pub(crate) fn undo_expected(
        &self,
        c: &Change,
        o: &ChangeOptions,
        origin: Origin,
        warnings: Vec<String>,
    ) -> Result<ChangeResult> {
        let id = c
            .new
            .vendor_id
            .as_deref()
            .ok_or_else(|| Error::Usage("change has no recorded resource ID".into()))?;
        let current = self
            .store
            .expected_at(&self.scope, self.address.as_deref(), c.new.kind, id)?
            .and_then(|e| e.settings);
        let empty = Settings::new();
        let old = c.expected_before.as_ref().unwrap_or(&empty);
        let after = c.expected_after.as_ref().unwrap_or(&empty);
        let mut restored = current.clone().unwrap_or_default();
        let schema = self.schema(c.new.kind);
        let mut conflicts = vec![];
        let mut result = no_change(warnings, Some(id.to_owned()));
        for field in diff(old, after, schema) {
            let key = field.path;
            let live = restored.get(&key);
            if equal(live, field.before.as_ref()) {
                continue;
            }
            if !equal(live, field.after.as_ref()) {
                conflicts.push(key.clone());
            }
            if field.before.as_ref().is_some_and(redacted) {
                result.warnings.push(format!("Cannot restore field {key}"));
                continue;
            }
            match field.before {
                Some(value) => {
                    restored.insert(key, value);
                }
                None => {
                    restored.remove(&key);
                }
            }
        }
        if !conflicts.is_empty() && !o.overwrite {
            return Err(Error::Conflict { fields: conflicts });
        }
        let restored = if restored.is_empty() && c.expected_before.is_none() {
            None
        } else {
            Some(restored)
        };
        if restored == current {
            return Ok(result);
        }
        let mut secrets = redact::Secrets::default();
        for settings in [Some(old), Some(after), current.as_ref(), restored.as_ref()]
            .into_iter()
            .flatten()
        {
            secrets.collect(&Value::Object(settings.clone()), schema);
        }
        result.changes = secrets.changes(
            &diff(
                current.as_ref().unwrap_or(&empty),
                restored.as_ref().unwrap_or(&empty),
                schema,
            ),
            schema,
        );
        if o.dry_run {
            result.status = Status::DryRun;
            return Ok(result);
        }
        let mut new: NewChange = c.new.clone();
        new.operation = "undo".into();
        new.address.clone_from(&self.address);
        new.origin = origin;
        new.undoes = Some(c.id);
        new.forced = o.force;
        new.inputs = json!({"target":format_id(c.id)});
        new.requested = Settings::new();
        let _sending = self.drain.begin_send()?;
        let id = self.store.record_expected_only(&new, restored)?;
        result.change_id = Some(format_id(id));
        result.status = Status::StateUpdated;
        result.undoable = true;
        Ok(result)
    }
}
