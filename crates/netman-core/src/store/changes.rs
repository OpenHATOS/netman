use super::{Store, decode, encode, expected, storage};
use crate::{
    diff::FieldChange,
    error::{Error, Result},
    model::{Kind, Resource, Settings},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    pub controller: String,
    pub site: String,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Create,
    Update,
    Delete,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Pending,
    Succeeded,
    Failed,
    Unknown,
}
impl Outcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Interface {
    Cli,
    Mcp,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Origin {
    pub interface: Interface,
    pub os_user: String,
    #[serde(default)]
    pub pid: u32,
    pub client: Option<String>,
    pub actor: Option<String>,
    pub reason: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NewChange {
    #[serde(default)]
    pub address: Option<String>,
    pub scope: Scope,
    pub operation: String,
    pub action: Action,
    pub kind: Kind,
    pub vendor_id: Option<String>,
    pub name: String,
    pub inputs: Value,
    pub requested: Settings,
    pub before: Option<Resource>,
    pub existing_ids: Vec<String>,
    pub origin: Origin,
    pub forced: bool,
    pub undoes: Option<i64>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finish {
    #[serde(default)]
    pub side_effects_unknown: Option<bool>,
    pub outcome: Outcome,
    pub after: Option<Resource>,
    #[serde(with = "stored_field_changes")]
    pub side_effects: Vec<FieldChange>,
    pub error: Option<String>,
}
// Wrap present values in a one-element array so JSON null remains distinct
// from a field that was absent.
mod stored_field_changes {
    use super::FieldChange;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use serde_json::Value;

    #[derive(Serialize, Deserialize)]
    struct StoredFieldChange {
        path: String,
        before: Option<[Value; 1]>,
        after: Option<[Value; 1]>,
    }

    pub fn serialize<S: Serializer>(
        changes: &[FieldChange],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        changes
            .iter()
            .map(|change| StoredFieldChange {
                path: change.path.clone(),
                before: change.before.clone().map(|value| [value]),
                after: change.after.clone().map(|value| [value]),
            })
            .collect::<Vec<_>>()
            .serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<FieldChange>, D::Error> {
        Ok(Vec::<StoredFieldChange>::deserialize(deserializer)?
            .into_iter()
            .map(|change| FieldChange {
                path: change.path,
                before: change.before.map(|[value]| value),
                after: change.after.map(|[value]| value),
            })
            .collect())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Change {
    pub id: i64,
    pub created_at: String,
    pub trace_id: String,
    pub new: NewChange,
    pub finish: Finish,
    pub state_only: bool,
    /// A later observation cannot establish the original write's side effects.
    /// Older records may lack this information.
    #[serde(default)]
    pub settled_late: Option<bool>,
    #[serde(default)]
    pub matched_by_name: bool,
    pub expected_before: Option<Settings>,
    pub expected_after: Option<Settings>,
}
#[derive(Debug, Clone)]
pub struct ChangeFilter {
    pub scope: Option<Scope>,
    pub limit: u32,
    pub kind: Option<Kind>,
    pub outcome: Option<Outcome>,
}
#[must_use]
pub fn format_id(id: i64) -> String {
    format!("chg_{id:04}")
}
/// Parse a change ID.
/// # Errors
/// Returns an error if the ID is invalid.
pub fn parse_id(s: &str) -> Result<i64> {
    s.strip_prefix("chg_")
        .unwrap_or(s)
        .parse::<i64>()
        .ok()
        .filter(|id| *id > 0)
        .ok_or_else(|| Error::Usage("invalid change ID".into()))
}

fn pending(c: &NewChange) -> Change {
    Change {
        id: 0,
        created_at: jiff::Timestamp::now().to_string(),
        trace_id: Uuid::new_v4().simple().to_string(),
        new: c.clone(),
        finish: Finish {
            side_effects_unknown: None,
            outcome: Outcome::Pending,
            after: None,
            side_effects: vec![],
            error: None,
        },
        state_only: false,
        settled_late: Some(false),
        matched_by_name: false,
        expected_before: None,
        expected_after: None,
    }
}
fn insert(conn: &Connection, change: &Change) -> Result<i64> {
    conn.execute(
        "INSERT INTO changes(controller,kind,outcome,record) VALUES (?1,?2,?3,?4)",
        params![
            change.new.scope.controller,
            change.new.kind.as_str(),
            change.finish.outcome.as_str(),
            encode(change)?
        ],
    )
    .map_err(storage)?;
    Ok(conn.last_insert_rowid())
}
pub(super) fn read(conn: &Connection, id: i64) -> Result<Option<Change>> {
    let record = conn
        .query_row("SELECT record FROM changes WHERE id=?1", [id], |r| {
            r.get::<_, String>(0)
        })
        .optional()
        .map_err(storage)?;
    record
        .map(|record| {
            let mut c: Change = decode(&record)?;
            c.id = id;
            Ok(c)
        })
        .transpose()
}
fn list(conn: &Connection, sql: &str, args: impl rusqlite::Params) -> Result<Vec<Change>> {
    let mut stmt = conn.prepare(sql).map_err(storage)?;
    let rows = stmt
        .query_map(args, |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
        .map_err(storage)?;
    rows.map(|row| {
        let (id, record) = row.map_err(storage)?;
        let mut c: Change = decode(&record)?;
        c.id = id;
        Ok(c)
    })
    .collect()
}
pub(crate) struct LiveWriter<'a> {
    store: &'a Store,
    pub(crate) id: i64,
}
impl Drop for LiveWriter<'_> {
    fn drop(&mut self) {
        self.store.live_writers.lock().unwrap().remove(&self.id);
    }
}

pub(super) const UNDONE_IDS_SQL: &str =
    "SELECT DISTINCT json_extract(record, '$.new.undoes') FROM changes
    WHERE controller=?1 AND outcome='succeeded'
      AND json_extract(record, '$.new.scope.site')=?2
      AND json_extract(record, '$.new.undoes') IN (SELECT value FROM json_each(?3))
      AND (json_extract(record, '$.new.address') IS NULL OR json_extract(record, '$.new.address')=?4
        OR (SELECT json_extract(original.record, '$.new.address') FROM changes original
            WHERE original.id=json_extract(changes.record, '$.new.undoes')) IS NULL)";

pub(crate) fn superseded(c: &Change, related: &[Change]) -> bool {
    related.iter().any(|later| {
        later.id > c.id
            && later.finish.outcome == Outcome::Succeeded
            && !later.state_only
            && (c.new.vendor_id.is_some() && later.new.vendor_id == c.new.vendor_id
                || c.new.action == Action::Create
                    && c.new.vendor_id.is_none()
                    && later.new.name == c.new.name)
    })
}

fn other_unbound_create(id: i64, c: &NewChange, related: &[Change]) -> bool {
    c.action == Action::Create
        && c.vendor_id.is_none()
        && related.iter().any(|later| {
            later.id != id
                && later.new.action == Action::Create
                && later.new.vendor_id.is_none()
                && later.new.name == c.name
                && matches!(later.finish.outcome, Outcome::Pending | Outcome::Unknown)
        })
}

fn related_changes(conn: &rusqlite::Connection, c: &NewChange) -> Result<Vec<Change>> {
    list(
        conn,
        "SELECT id,record FROM changes WHERE controller=?1 AND kind=?2
         AND json_extract(record, '$.new.scope.site')=?3
         AND (json_extract(record, '$.new.address') IS NULL OR json_extract(record, '$.new.address')=?4)",
        params![c.scope.controller, c.kind.as_str(), c.scope.site, c.address],
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Settlement {
    Finished,
    Superseded,
    Ambiguous,
}

impl Store {
    /// Persist a pending change.
    /// # Errors
    /// Returns an error if storage fails.
    pub fn insert_pending(&self, c: &NewChange) -> Result<i64> {
        insert(&*self.lock()?, &pending(c))
    }
    pub(crate) fn insert_live_pending(&self, c: &NewChange) -> Result<LiveWriter<'_>> {
        // Hold the same lock used by settlement until the row is registered.
        let mut writers = self.live_writers.lock().unwrap();
        let conn = self.lock()?;
        let id = insert(&conn, &pending(c))?;
        writers.insert(id);
        Ok(LiveWriter { store: self, id })
    }

    pub(crate) fn unsettled_for_settlement(&self, controller: &str) -> Result<Vec<Change>> {
        let writers = self.live_writers.lock().unwrap();
        let mut changes = self.unsettled(controller)?;
        changes.retain(|change| !writers.contains(&change.id));
        Ok(changes)
    }

    /// Settle a change and update expected state atomically.
    /// # Errors
    /// Returns an error if the change is missing, invalid or storage fails.
    pub fn finish(&self, id: i64, f: &Finish) -> Result<()> {
        self.finish_record(id, f, None, None).map(|_| ())
    }

    pub(crate) fn finish_settled(
        &self,
        id: i64,
        f: &Finish,
        matching: &NewChange,
    ) -> Result<Settlement> {
        self.finish_record(id, f, Some(matching), None)
    }

    pub(crate) fn finish_write(
        &self,
        id: i64,
        f: &Finish,
        inputs: Value,
        matching: Option<&NewChange>,
    ) -> Result<Settlement> {
        self.finish_record(id, f, matching, Some(inputs))
    }

    pub(crate) fn record_created_id(&self, id: i64, vendor_id: &str) -> Result<()> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(storage)?;
        let mut c = read(&tx, id)?.ok_or_else(|| Error::Storage("change not found".into()))?;
        if c.new.action != Action::Create || c.finish.outcome != Outcome::Pending {
            return Err(Error::Storage("change is not a pending create".into()));
        }
        c.new.vendor_id = Some(vendor_id.into());
        tx.execute(
            "UPDATE changes SET record=?1 WHERE id=?2",
            params![encode(&c)?, id],
        )
        .map_err(storage)?;
        tx.commit().map_err(storage)
    }

    fn finish_record(
        &self,
        id: i64,
        f: &Finish,
        matching: Option<&NewChange>,
        inputs: Option<Value>,
    ) -> Result<Settlement> {
        if f.outcome == Outcome::Pending {
            return Err(Error::Storage(
                "cannot finish a change with a pending outcome".into(),
            ));
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(storage)?;
        let mut c = read(&tx, id)?.ok_or_else(|| Error::Storage("change not found".into()))?;
        if matches!(c.finish.outcome, Outcome::Succeeded | Outcome::Failed) {
            return Err(Error::Storage("change already settled".into()));
        }
        let settlement = if let Some(matching) = matching {
            let related = related_changes(&tx, matching)?;
            if superseded(&c, &related)
                || (c.new.action == Action::Create
                    && c.new.vendor_id.is_none()
                    && f.after.as_ref().is_some_and(|resource| {
                        related.iter().any(|later| {
                            later.id > c.id
                                && later.finish.outcome == Outcome::Succeeded
                                && !later.state_only
                                && later.new.vendor_id.as_deref() == Some(resource.id.as_str())
                        })
                    }))
            {
                Settlement::Superseded
            } else if (f.outcome == Outcome::Succeeded
                && other_unbound_create(id, &c.new, &related))
                || (c.new.action == Action::Create
                    && c.new.vendor_id.is_none()
                    && f.after.as_ref().is_some_and(|resource| {
                        related.iter().any(|later| {
                            later.id != c.id
                                && later.new.action == Action::Create
                                && later.new.vendor_id.as_deref() == Some(resource.id.as_str())
                        })
                    }))
            {
                Settlement::Ambiguous
            } else {
                Settlement::Finished
            }
        } else {
            Settlement::Finished
        };
        let superseded = settlement != Settlement::Finished;
        if superseded && c.finish.outcome == Outcome::Unknown {
            return Ok(settlement);
        }
        let unknown = Finish {
            side_effects_unknown: None,
            outcome: Outcome::Unknown,
            after: None,
            side_effects: vec![],
            error: None,
        };
        let f = if superseded { &unknown } else { f };
        let delayed = matching.is_some() && inputs.is_none() && !superseded;
        c.finish = f.clone();
        if let Some(inputs) = inputs {
            c.new.inputs = inputs;
        }
        c.settled_late = Some(delayed);
        if c.new.action == Action::Create && f.outcome == Outcome::Succeeded {
            c.matched_by_name = c.new.vendor_id.is_none() && f.after.is_some();
            c.new.vendor_id = f
                .after
                .as_ref()
                .map(|resource| resource.id.clone())
                .or(c.new.vendor_id);
        }
        if f.outcome == Outcome::Succeeded {
            expected::apply(&tx, &mut c, delayed)?;
        }
        tx.execute(
            "UPDATE changes SET outcome=?1,record=?2 WHERE id=?3",
            params![f.outcome.as_str(), encode(&c)?, id],
        )
        .map_err(storage)?;
        tx.commit().map_err(storage)?;
        Ok(settlement)
    }
    /// Record a change to expected state alone.
    /// # Errors
    /// Returns an error if the resource ID is missing or storage fails.
    pub fn record_state_only(&self, c: &NewChange, settings: &Settings) -> Result<i64> {
        self.record_expected_only(c, Some(settings.clone()))
    }

    pub(crate) fn record_expected_only(
        &self,
        c: &NewChange,
        settings: Option<Settings>,
    ) -> Result<i64> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(storage)?;
        let mut change = pending(c);
        change.state_only = true;
        change.finish.outcome = Outcome::Succeeded;
        expected::state_only(&tx, &mut change, settings)?;
        let id = insert(&tx, &change)?;
        tx.commit().map_err(storage)?;
        Ok(id)
    }
    pub(crate) fn undone_by(
        &self,
        scope: &Scope,
        address: Option<&str>,
        id: i64,
    ) -> Result<Option<i64>> {
        self.lock()?
            .query_row(
                "SELECT id FROM changes WHERE controller=?1 AND outcome='succeeded'
             AND json_extract(record, '$.new.scope.site')=?2
             AND json_extract(record, '$.new.undoes')=?3
             AND (json_extract(record, '$.new.address') IS NULL OR json_extract(record, '$.new.address')=?4
        OR (SELECT json_extract(original.record, '$.new.address') FROM changes original
            WHERE original.id=json_extract(changes.record, '$.new.undoes')) IS NULL) ORDER BY id DESC LIMIT 1",
                params![scope.controller, scope.site, id, address],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage)
    }

    pub(crate) fn undone_ids(
        &self,
        scope: &Scope,
        address: Option<&str>,
        ids: &[i64],
    ) -> Result<std::collections::HashSet<i64>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(UNDONE_IDS_SQL).map_err(storage)?;
        let rows = stmt
            .query_map(
                params![scope.controller, scope.site, encode(&ids)?, address],
                |row| row.get(0),
            )
            .map_err(storage)?;
        rows.map(|row| row.map_err(storage)).collect()
    }

    /// Read a change by ID.
    /// # Errors
    /// Returns an error if storage fails.
    pub fn change(&self, id: i64) -> Result<Option<Change>> {
        read(&*self.lock()?, id)
    }
    /// List matching changes newest first.
    /// # Errors
    /// Returns an error if storage fails.
    pub fn changes(&self, f: &ChangeFilter) -> Result<Vec<Change>> {
        list(
            &*self.lock()?,
            "SELECT id,record FROM changes
             WHERE (?1 IS NULL OR kind=?1)
               AND (?2 IS NULL OR outcome=?2)
               AND (?3 IS NULL OR controller=?3)
               AND (?4 IS NULL OR json_extract(record, '$.new.scope.site')=?4)
             ORDER BY id DESC LIMIT ?5",
            params![
                f.kind.map(Kind::as_str),
                f.outcome.map(Outcome::as_str),
                f.scope.as_ref().map(|scope| scope.controller.as_str()),
                f.scope.as_ref().map(|scope| scope.site.as_str()),
                f.limit
            ],
        )
    }
    pub(crate) fn related_changes(&self, c: &NewChange) -> Result<Vec<Change>> {
        related_changes(&*self.lock()?, c)
    }

    /// List pending or unknown changes for a controller.
    /// # Errors
    /// Returns an error if storage fails.
    pub fn unsettled(&self, controller: &str) -> Result<Vec<Change>> {
        list(
            &*self.lock()?,
            "SELECT id,record FROM changes WHERE controller=?1 AND outcome IN ('pending','unknown') ORDER BY id DESC",
            [controller],
        )
    }
}
