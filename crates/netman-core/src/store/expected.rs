use super::{
    Store,
    changes::{self, Action, Change, Outcome, Scope},
    decode, encode, storage,
};
use crate::{
    diff::same,
    error::{Error, Result},
    model::{Kind, Settings},
};
use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq)]
pub struct Expected {
    pub netman_id: String,
    pub vendor_id: String,
    pub settings: Option<Settings>,
}
fn read(
    conn: &Connection,
    scope: &Scope,
    address: Option<&str>,
    kind: Kind,
    vendor_id: &str,
) -> Result<Option<(Expected, String)>> {
    let row = conn.query_row("SELECT netman_id,settings,address FROM resources WHERE controller=?1 AND site=?2 AND kind=?3 AND vendor_id=?4 AND address IN (?5, '') ORDER BY address DESC LIMIT 1",
        params![scope.controller, scope.site, kind.as_str(), vendor_id, address.unwrap_or_default()], |r| Ok((r.get::<_,String>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,String>(2)?))).optional().map_err(storage)?;
    row.map(|(netman_id, settings, address)| {
        Ok((
            Expected {
                netman_id,
                vendor_id: vendor_id.into(),
                settings: settings.as_deref().map(decode).transpose()?,
            },
            address,
        ))
    })
    .transpose()
}
fn save(
    conn: &Connection,
    scope: &Scope,
    address: Option<&str>,
    kind: Kind,
    expected: &Expected,
) -> Result<()> {
    conn.execute("INSERT INTO resources(controller,site,kind,vendor_id,netman_id,settings,address) VALUES (?1,?2,?3,?4,?5,?6,?7)
        ON CONFLICT(controller,site,address,kind,vendor_id) DO UPDATE SET netman_id=excluded.netman_id, settings=excluded.settings",
        params![scope.controller, scope.site, kind.as_str(), expected.vendor_id, expected.netman_id, expected.settings.as_ref().map(encode).transpose()?, address.unwrap_or_default()]).map_err(storage)?;
    Ok(())
}
fn vendor_id(c: &Change) -> Result<&str> {
    c.finish
        .after
        .as_ref()
        .map(|r| r.id.as_str())
        .or(c.new.vendor_id.as_deref())
        .ok_or_else(|| Error::Storage("change has no resource ID".into()))
}
fn prior(conn: &Connection, c: &Change, id: &str) -> Result<Option<Expected>> {
    let scope = &c.new.scope;
    let kind = c.new.kind;
    if c.new.action == Action::Create
        && let Some(undoes) = c.new.undoes
        && let Some(old) = changes::read(conn, undoes)?
        && old.new.action == Action::Delete
        && old.finish.outcome == Outcome::Succeeded
        && old.new.scope == *scope
        && (old.new.address.is_none() || old.new.address == c.new.address)
        && old.new.kind == kind
    {
        let old_id = vendor_id(&old)?;
        if let Some((expected, address)) =
            read(conn, scope, c.new.address.as_deref(), kind, old_id)?
            && expected.settings.is_none()
        {
            conn.execute("DELETE FROM resources WHERE controller=?1 AND site=?2 AND kind=?3 AND vendor_id=?4 AND address=?5",
                params![scope.controller, scope.site, kind.as_str(), old_id, address]).map_err(storage)?;
            return Ok(Some(expected));
        }
    }
    Ok(read(conn, scope, c.new.address.as_deref(), kind, id)?.map(|(expected, _)| expected))
}
fn record(
    conn: &Connection,
    c: &mut Change,
    id: String,
    old: Option<Expected>,
    settings: Option<Settings>,
) -> Result<()> {
    c.expected_before = old.as_ref().and_then(|e| e.settings.clone());
    c.expected_after.clone_from(&settings);
    let expected = Expected {
        netman_id: old.map_or_else(|| Uuid::now_v7().to_string(), |e| e.netman_id),
        vendor_id: id,
        settings,
    };
    save(
        conn,
        &c.new.scope,
        c.new.address.as_deref(),
        c.new.kind,
        &expected,
    )
}
pub(super) fn apply(conn: &Connection, c: &mut Change, delayed: bool) -> Result<()> {
    let id = vendor_id(c)?.to_owned();
    let old = prior(conn, c, &id)?;
    let settings = if c.new.action == Action::Delete {
        None
    } else {
        let after = c.finish.after.as_ref();
        let mut settings = if let Some(tracked) = old.as_ref().and_then(|e| e.settings.as_ref()) {
            tracked.clone()
        } else if let Some(after) = after {
            let mut settings = after.settings.clone();
            for effect in &c.finish.side_effects {
                if let Some(before) = &effect.before {
                    settings.insert(effect.path.clone(), before.clone());
                } else {
                    settings.remove(&effect.path);
                }
            }
            settings
        } else {
            c.new
                .before
                .as_ref()
                .map_or_else(Settings::new, |r| r.settings.clone())
        };
        // A delayed observation is the initial baseline of an untracked resource.
        if !delayed || after.is_none() || old.as_ref().and_then(|e| e.settings.as_ref()).is_some() {
            for (key, requested) in &c.new.requested {
                let value = after
                    .and_then(|r| r.settings.get(key))
                    .filter(|actual| same(actual, requested))
                    .unwrap_or(requested);
                settings.insert(key.clone(), value.clone());
            }
        }
        Some(settings)
    };
    record(conn, c, id, old, settings)
}
pub(super) fn state_only(
    conn: &Connection,
    c: &mut Change,
    settings: Option<Settings>,
) -> Result<()> {
    let id = vendor_id(c)?.to_owned();
    let old = read(
        conn,
        &c.new.scope,
        c.new.address.as_deref(),
        c.new.kind,
        &id,
    )?;
    record(conn, c, id, old.map(|(expected, _)| expected), settings)
}
impl Store {
    /// Read the expected state for a resource.
    /// # Errors
    /// Returns an error if storage fails.
    pub fn expected(&self, s: &Scope, kind: Kind, vendor_id: &str) -> Result<Option<Expected>> {
        self.expected_at(s, None, kind, vendor_id)
    }
    pub(crate) fn expected_at(
        &self,
        s: &Scope,
        address: Option<&str>,
        kind: Kind,
        vendor_id: &str,
    ) -> Result<Option<Expected>> {
        Ok(read(&*self.lock()?, s, address, kind, vendor_id)?.map(|(expected, _)| expected))
    }
}
