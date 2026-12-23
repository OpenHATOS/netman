use super::*;
use crate::{
    diff::FieldChange,
    engine::ChangeOptions,
    model::{Kind, Resource, Settings},
};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt};
use tempfile::TempDir;

fn settings(v: Value) -> Settings {
    let Value::Object(settings) = v else {
        panic!("expected settings object")
    };
    settings
}
fn resource(id: &str, v: Value) -> Resource {
    Resource {
        kind: Kind::Networks,
        id: id.into(),
        name: "invented-network-marker".into(),
        settings: settings(v),
        official: None,
    }
}
fn change() -> NewChange {
    NewChange {
        address: None,
        scope: Scope {
            controller: "home".into(),
            site: "test-site".into(),
        },
        operation: "network update".into(),
        action: Action::Update,
        kind: Kind::Networks,
        vendor_id: Some("a".into()),
        name: "invented-network-marker".into(),
        inputs: json!({}),
        requested: settings(json!({"vlan":30})),
        before: Some(resource("a", json!({"vlan":20,"upnp":true}))),
        existing_ids: vec![],
        origin: Origin {
            interface: Interface::Cli,
            os_user: "tester".into(),
            pid: 42,
            client: None,
            actor: None,
            reason: None,
        },
        forced: false,
        undoes: None,
    }
}
fn setup() -> (TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("db"), &DbKey::from_bytes([1; 32])).unwrap();
    (dir, store)
}
fn success(
    store: &Store,
    c: &NewChange,
    after: Option<Resource>,
    side_effects: Vec<FieldChange>,
) -> i64 {
    let id = store.insert_pending(c).unwrap();
    store
        .finish(
            id,
            &Finish {
                side_effects_unknown: None,
                outcome: Outcome::Succeeded,
                after,
                side_effects,
                error: None,
            },
        )
        .unwrap();
    id
}
fn expected(store: &Store, id: &str) -> Expected {
    store
        .expected(&change().scope, Kind::Networks, id)
        .unwrap()
        .unwrap()
}

#[test]
fn database_file_is_private() {
    let (dir, store) = setup();
    assert_eq!(
        fs::metadata(dir.path().join("db"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let mode: String = store
        .conn
        .lock()
        .unwrap()
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    let parent = dir.path().join("new");
    Store::open(&parent.join("db"), &DbKey::from_bytes([1; 32])).unwrap();
    assert_eq!(
        fs::metadata(&parent).unwrap().permissions().mode() & 0o777,
        0o700
    );
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
    Store::open(&parent.join("db"), &DbKey::from_bytes([1; 32])).unwrap();
    assert_eq!(
        fs::metadata(parent).unwrap().permissions().mode() & 0o777,
        0o755
    );
}
#[test]
fn file_is_encrypted() {
    let (dir, store) = setup();
    store.insert_pending(&change()).unwrap();
    for file in ["db", "db-wal"] {
        let bytes = fs::read(dir.path().join(file)).unwrap();
        assert_ne!(bytes, [] as [u8; 0]);
        for marker in [b"SQLite format 3".as_slice(), b"invented-network-marker"] {
            assert!(!bytes.windows(marker.len()).any(|w| w == marker));
        }
    }
}
#[test]
fn wrong_key_is_a_clear_error() {
    let (dir, store) = setup();
    store.insert_pending(&change()).unwrap();
    drop(store);
    let path = dir.path().join("db");
    let before = fs::read(&path).unwrap();
    assert!(
        matches!(Store::open(&path, &DbKey::from_bytes([2;32])), Err(Error::Storage(s)) if s.contains("key"))
    );
    assert_eq!(fs::read(path).unwrap(), before);
}
#[test]
fn newer_database_is_refused_untouched() {
    let (dir, store) = setup();
    store
        .conn
        .lock()
        .unwrap()
        .pragma_update(None, "user_version", 999)
        .unwrap();
    drop(store);
    let path = dir.path().join("db");
    let before = fs::read(&path).unwrap();
    assert!(
        matches!(Store::open(&path, &DbKey::from_bytes([1;32])), Err(Error::Storage(s)) if s.contains("newer version of netman"))
    );
    assert_eq!(fs::read(&path).unwrap(), before);
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.pragma_update(None, "key", format!("x'{}'", "01".repeat(32)))
        .unwrap();
    let version: i64 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, 999);
}
#[test]
fn change_ids_round_trip() {
    let _dir = tempfile::tempdir().unwrap();
    assert_eq!(format_id(142), "chg_0142");
    assert_eq!(parse_id("chg_0142").unwrap(), 142);
    assert_eq!(parse_id("142").unwrap(), 142);
    assert_eq!(format_id(12345), "chg_12345");
    assert!(parse_id("x").is_err());
}
#[test]
fn pending_change_survives_reopen() {
    let (dir, store) = setup();
    let id = store.insert_pending(&change()).unwrap();
    drop(store);
    let store = Store::open(&dir.path().join("db"), &DbKey::from_bytes([1; 32])).unwrap();
    let rows = store.unsettled("home").unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, id);
    assert_eq!(rows[0].finish.outcome, Outcome::Pending);
    assert_eq!(rows[0].new, change());
    assert_eq!(rows[0].trace_id.len(), 32);
    assert!(rows[0].trace_id.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(rows[0].created_at.parse::<jiff::Timestamp>().is_ok());
    let other = store.insert_pending(&change()).unwrap();
    let rows = store
        .changes(&ChangeFilter {
            scope: None,
            limit: 1,
            kind: Some(Kind::Networks),
            outcome: Some(Outcome::Pending),
        })
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, other);
    assert_eq!(
        store
            .changes(&ChangeFilter {
                scope: None,
                limit: 10,
                kind: Some(Kind::Wifi),
                outcome: None
            })
            .unwrap(),
        []
    );
}
#[test]
fn success_on_untracked_resource_records_all_but_side_effects() {
    let (_dir, store) = setup();
    let effects = vec![
        FieldChange {
            path: "upnp".into(),
            before: Some(json!(true)),
            after: Some(json!(false)),
        },
        FieldChange {
            path: "extra".into(),
            before: None,
            after: Some(Value::Null),
        },
    ];
    let id = success(
        &store,
        &change(),
        Some(resource("a", json!({"vlan":30,"upnp":false,"extra":null}))),
        effects.clone(),
    );
    assert_eq!(
        store.change(id).unwrap().unwrap().finish.side_effects,
        effects
    );
    assert_eq!(
        expected(&store, "a").settings,
        Some(settings(json!({"vlan":30,"upnp":true})))
    );
}
#[test]
fn success_on_tracked_resource_updates_only_requested_fields() {
    let (_dir, store) = setup();
    let mut c = change();
    store
        .record_state_only(&c, &settings(json!({"vlan":20,"name":"A"})))
        .unwrap();
    c.before = Some(resource("a", json!({"vlan":20,"name":"B"})));
    success(
        &store,
        &c,
        Some(resource("a", json!({"vlan":30,"name":"B"}))),
        vec![],
    );
    assert_eq!(
        expected(&store, "a").settings,
        Some(settings(json!({"vlan":30,"name":"A"})))
    );
}
#[test]
fn delete_records_expected_absence() {
    let (_dir, store) = setup();
    let mut c = change();
    c.action = Action::Delete;
    success(&store, &c, None, vec![]);
    assert_eq!(expected(&store, "a").settings, None);
}
#[test]
fn recreate_keeps_netman_id() {
    let (_dir, store) = setup();
    let mut c = change();
    c.action = Action::Delete;
    let id = success(&store, &c, None, vec![]);
    let old = expected(&store, "a");
    c.action = Action::Create;
    c.vendor_id = None;
    c.before = None;
    c.undoes = Some(id);
    success(&store, &c, Some(resource("b", json!({"vlan":30}))), vec![]);
    let new = expected(&store, "b");
    assert_eq!(old.netman_id, new.netman_id);
    assert_eq!(new.vendor_id, "b");
    assert_eq!(
        uuid::Uuid::parse_str(&new.netman_id)
            .unwrap()
            .get_version_num(),
        7
    );
    assert!(store.expected(&c.scope, c.kind, "a").unwrap().is_none());
}
#[test]
fn failed_and_unknown_leave_expected_alone() {
    let (_dir, store) = setup();
    let c = change();
    let baseline = settings(json!({"vlan":20}));
    store.record_state_only(&c, &baseline).unwrap();
    for outcome in [Outcome::Failed, Outcome::Unknown] {
        let id = store.insert_pending(&c).unwrap();
        store
            .finish(
                id,
                &Finish {
                    side_effects_unknown: None,
                    outcome,
                    after: Some(resource("a", json!({"vlan":30}))),
                    side_effects: vec![],
                    error: Some("test error".into()),
                },
            )
            .unwrap();
        assert_eq!(expected(&store, "a").settings, Some(baseline.clone()));
        assert_eq!(store.change(id).unwrap().unwrap().finish.outcome, outcome);
    }
}
#[test]
fn state_only_change_stores_old_and_new_expected() {
    let (_dir, store) = setup();
    let c = change();
    let old = settings(json!({"vlan":20}));
    let new = settings(json!({"vlan":30}));
    store.record_state_only(&c, &old).unwrap();
    let id = store.record_state_only(&c, &new).unwrap();
    let row = store.change(id).unwrap().unwrap();
    assert!(row.state_only);
    assert_eq!(row.finish.outcome, Outcome::Succeeded);
    assert_eq!(row.expected_before, Some(old));
    assert_eq!(row.expected_after, Some(new.clone()));
    assert_eq!(expected(&store, "a").settings, Some(new));
}

#[test]
fn restored_database_and_sidecars_are_private() {
    let (dir, store) = setup();
    drop(store);
    let path = dir.path().join("db");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let store = Store::open(&path, &DbKey::from_bytes([1; 32])).unwrap();
    store.insert_pending(&change()).unwrap();
    for name in ["db", "db-wal", "db-shm"] {
        assert_eq!(
            fs::metadata(dir.path().join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn database_symlink_and_directory_are_refused() {
    let (dir, store) = setup();
    drop(store);
    let target = dir.path().join("db");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    let bytes = fs::read(&target).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert!(Store::open(&link, &DbKey::from_bytes([1; 32])).is_err());
    assert_eq!(fs::read(&target).unwrap(), bytes);
    assert_eq!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o644
    );
    assert!(Store::open(dir.path(), &DbKey::from_bytes([1; 32])).is_err());
}

#[test]
fn only_unsettled_changes_can_be_finished_with_non_pending_outcomes() {
    let (_dir, store) = setup();
    let id = store.insert_pending(&change()).unwrap();
    let mut finish = Finish {
        side_effects_unknown: None,
        outcome: Outcome::Pending,
        after: None,
        side_effects: vec![],
        error: Some("invented error".into()),
    };
    assert!(store.finish(id, &finish).is_err());
    let current = store.change(id).unwrap().unwrap();
    assert_eq!(current.finish.outcome, Outcome::Pending);
    assert_eq!(current.finish.error, None);
    finish.outcome = Outcome::Failed;
    store.finish(id, &finish).unwrap();
    assert!(store.finish(id, &finish).is_err());
    assert!(store.finish(id + 1, &finish).is_err());
}

#[test]
fn change_key_keeps_records_and_locks_out_the_old_key() {
    let (dir, store) = setup();
    let id = store.insert_pending(&change()).unwrap();
    let new = DbKey::from_bytes([2; 32]);
    store.change_key(&new).unwrap();
    assert_eq!(store.change(id).unwrap().unwrap().new, change());
    let mode: String = store
        .conn
        .lock()
        .unwrap()
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    let wal = dir.path().join("db-wal");
    assert!(!wal.exists() || wal.metadata().unwrap().len() == 0);
    let copy = tempfile::tempdir().unwrap();
    for name in ["db", "db-wal"] {
        let source = dir.path().join(name);
        if source.exists() {
            fs::copy(source, copy.path().join(name)).unwrap();
        }
    }
    for path in [dir.path().join("db"), copy.path().join("db")] {
        assert!(
            matches!(Store::open(&path, &DbKey::from_bytes([1; 32])), Err(Error::Storage(s)) if s.contains("key"))
        );
    }
    drop(store);
    for path in [dir.path().join("db"), copy.path().join("db")] {
        let reopened = Store::open(&path, &new).unwrap();
        assert_eq!(reopened.change(id).unwrap().unwrap().new, change());
    }
}

#[test]
fn existing_sidecars_become_private_and_keep_committed_data() {
    let (dir, store) = setup();
    let id = store.insert_pending(&change()).unwrap();
    let restored = tempfile::tempdir().unwrap();
    for name in ["db", "db-wal", "db-shm"] {
        let path = restored.path().join(name);
        fs::copy(dir.path().join(name), &path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
    }
    assert!(restored.path().join("db-wal").metadata().unwrap().len() > 0);
    let reopened = Store::open(&restored.path().join("db"), &DbKey::from_bytes([1; 32])).unwrap();
    assert_eq!(reopened.change(id).unwrap().unwrap().new, change());
    for name in ["db-wal", "db-shm"] {
        assert_eq!(
            restored
                .path()
                .join(name)
                .metadata()
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn sidecar_symlink_is_refused() {
    let (dir, store) = setup();
    drop(store);
    let target = dir.path().join("target");
    fs::write(&target, b"fixture").unwrap();
    for name in ["db-wal", "db-shm"] {
        let sidecar = dir.path().join(name);
        std::os::unix::fs::symlink(&target, &sidecar).unwrap();
        assert!(
            matches!(Store::open(&dir.path().join("db"), &DbKey::from_bytes([1; 32])), Err(Error::Storage(message)) if message.contains("sidecar"))
        );
        assert_eq!(fs::read(&target).unwrap(), b"fixture");
        fs::remove_file(&sidecar).unwrap();
        fs::create_dir(&sidecar).unwrap();
        assert!(
            matches!(Store::open(&dir.path().join("db"), &DbKey::from_bytes([1; 32])), Err(Error::Storage(message)) if message.contains("sidecar"))
        );
        fs::remove_dir(&sidecar).unwrap();
    }
}

#[test]
fn origin_keeps_the_process_id() {
    let (dir, store) = setup();
    let mut c = change();
    c.origin.pid = 12345;
    let id = store.insert_pending(&c).unwrap();
    drop(store);
    let store = Store::open(&dir.path().join("db"), &DbKey::from_bytes([1; 32])).unwrap();
    assert_eq!(store.change(id).unwrap().unwrap().new.origin.pid, 12345);
    let mut legacy = serde_json::to_value(&c.origin).unwrap();
    legacy.as_object_mut().unwrap().remove("pid");
    assert_eq!(serde_json::from_value::<Origin>(legacy).unwrap().pid, 0);
}

#[tokio::test]
async fn undo_invalid_state_only_delete_is_usage_error() {
    let (_dir, store) = setup();
    let id = store
        .record_state_only(&change(), &settings(json!({"vlan":20})))
        .unwrap();
    let mut row = store.change(id).unwrap().unwrap();
    row.new.action = Action::Delete;
    row.new.vendor_id = None;
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE changes SET record=?1 WHERE id=?2",
            rusqlite::params![encode(&row).unwrap(), id],
        )
        .unwrap();
    let scope = row.new.scope;
    let engine = crate::engine::Engine::new(
        scope,
        std::sync::Arc::new(crate::testing::FakeAdapter::new(vec![])),
        std::sync::Arc::new(store),
    );
    let output = engine
        .execute(
            crate::catalog::find("changes_show").unwrap(),
            crate::engine::Request {
                inputs: settings(json!({"target":format_id(id)})),
                options: ChangeOptions::default(),
                origin: change().origin,
            },
        )
        .await
        .unwrap();
    assert_eq!(output["undoable"], false);
    assert!(matches!(
        engine
            .undo(id, &ChangeOptions::default(), change().origin)
            .await,
        Err(Error::Usage(_))
    ));
}

#[tokio::test]
async fn undo_history_lookup_uses_index_after_reopening_large_database() {
    let (dir, store) = setup();
    let mut c = change();
    for _ in 0..2_000 {
        store
            .record_state_only(&c, &settings(json!({"vlan":20})))
            .unwrap();
    }
    c.undoes = Some(2_000);
    store
        .record_state_only(&c, &settings(json!({"vlan":30})))
        .unwrap();
    // Simulate an existing schema without the new index.
    store
        .lock()
        .unwrap()
        .execute("DROP INDEX IF EXISTS changes_undo_lookup", [])
        .unwrap();
    drop(store);
    let store = Store::open(&dir.path().join("db"), &DbKey::from_bytes([1; 32])).unwrap();
    {
        let conn = store.lock().unwrap();
        let mut stmt = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {}", changes::UNDONE_IDS_SQL))
            .unwrap();
        let details = stmt
            .query_map(
                rusqlite::params![
                    c.scope.controller,
                    c.scope.site,
                    "[1999,2000]",
                    Option::<String>::None
                ],
                |row| row.get::<_, String>(3),
            )
            .unwrap()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            details
                .iter()
                .any(|d| d.contains("SEARCH changes") && d.contains("changes_undo_lookup")),
            "{details:?}"
        );
    }
    assert_eq!(
        store.undone_ids(&c.scope, None, &[1999, 2000]).unwrap(),
        std::collections::HashSet::from([2000])
    );
    let engine = crate::engine::Engine::new(
        c.scope.clone(),
        std::sync::Arc::new(crate::testing::FakeAdapter::new(vec![])),
        std::sync::Arc::new(store),
    );
    let output = engine
        .execute(
            crate::catalog::find("changes_list").unwrap(),
            crate::engine::Request {
                inputs: Settings::new(),
                options: ChangeOptions::default(),
                origin: c.origin,
            },
        )
        .await
        .unwrap();
    let items = output["items"].as_array().unwrap();
    assert_eq!(items.len(), 100);
    assert_eq!(items[1]["id"], 2000);
    assert_eq!(items[1]["undoable"], false);
    assert_eq!(items[2]["undoable"], true);
}

#[tokio::test]
async fn undo_legacy_create_with_readback_only_warns_about_side_effects() {
    let (_dir, store) = setup();
    let mut c = change();
    c.action = Action::Create;
    c.before = None;
    let after = resource("a", json!({"vlan":30}));
    let id = success(&store, &c, Some(after.clone()), vec![]);
    let mut row = store.change(id).unwrap().unwrap();
    row.settled_late = None;
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE changes SET record=?1 WHERE id=?2",
            rusqlite::params![encode(&row).unwrap(), id],
        )
        .unwrap();
    let engine = crate::engine::Engine::new(
        c.scope,
        std::sync::Arc::new(crate::testing::FakeAdapter::new(vec![after])),
        std::sync::Arc::new(store),
    );
    let result = engine
        .undo(id, &ChangeOptions::default(), c.origin)
        .await
        .unwrap();
    assert!(
        result
            .warnings
            .iter()
            .any(|w| w.to_lowercase().contains("side effects"))
    );
    assert!(
        !result
            .warnings
            .iter()
            .any(|w| w.contains("Read-back unavailable"))
    );
}

#[test]
fn version_one_history_and_expected_state_survive_address_migration() {
    let (dir, store) = setup();
    let original = change();
    let settings = settings(json!({"vlan":20}));
    let id = store.record_state_only(&original, &settings).unwrap();
    let mut record = serde_json::to_value(store.change(id).unwrap().unwrap()).unwrap();
    record["new"].as_object_mut().unwrap().remove("address");
    record["finish"]
        .as_object_mut()
        .unwrap()
        .remove("side_effects_unknown");
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "UPDATE changes SET record=?1 WHERE id=?2",
            rusqlite::params![record.to_string(), id],
        )
        .unwrap();
        conn.execute_batch("ALTER TABLE resources RENAME TO addressed;
            CREATE TABLE resources (
                controller TEXT NOT NULL, site TEXT NOT NULL, kind TEXT NOT NULL,
                vendor_id TEXT NOT NULL, netman_id TEXT NOT NULL, settings TEXT,
                PRIMARY KEY (controller,site,kind,vendor_id)
            );
            INSERT INTO resources SELECT controller,site,kind,vendor_id,netman_id,settings FROM addressed;
            DROP TABLE addressed;
            PRAGMA user_version=1;").unwrap();
    }
    drop(store);
    let store = Store::open(&dir.path().join("db"), &DbKey::from_bytes([1; 32])).unwrap();
    let row = store.change(id).unwrap().unwrap();
    assert!(row.new.address.is_none());
    assert!(row.finish.side_effects_unknown.is_none());
    assert_eq!(
        store
            .expected_at(
                &original.scope,
                Some("https://new.invalid"),
                original.kind,
                original.vendor_id.as_deref().unwrap()
            )
            .unwrap()
            .unwrap()
            .settings,
        Some(settings)
    );
}

#[test]
fn legacy_original_is_undone_at_any_address() {
    let (_dir, store) = setup();
    let mut c = change();
    let id = success(&store, &c, Some(resource("a", json!({"vlan":30}))), vec![]);
    c.address = Some("https://first.invalid".into());
    c.undoes = Some(id);
    let undo_id = success(&store, &c, Some(resource("a", json!({"vlan":20}))), vec![]);
    let address = Some("https://second.invalid");
    assert_eq!(
        store.undone_by(&c.scope, address, id).unwrap(),
        Some(undo_id)
    );
    assert_eq!(
        store.undone_ids(&c.scope, address, &[id]).unwrap(),
        std::collections::HashSet::from([id])
    );
    c.undoes = None;
    let scoped = success(&store, &c, Some(resource("a", json!({"vlan":30}))), vec![]);
    c.undoes = Some(scoped);
    success(&store, &c, Some(resource("a", json!({"vlan":20}))), vec![]);
    assert_eq!(store.undone_by(&c.scope, address, scoped).unwrap(), None);
    assert!(
        store
            .undone_ids(&c.scope, address, &[scoped])
            .unwrap()
            .is_empty()
    );
}

#[test]
fn undo_delete_consumes_legacy_expected_row() {
    let (_dir, store) = setup();
    let mut c = change();
    c.action = Action::Delete;
    let id = success(&store, &c, None, vec![]);
    let legacy = store.expected(&c.scope, c.kind, "a").unwrap().unwrap();
    c.action = Action::Create;
    c.address = Some("https://first.invalid".into());
    c.undoes = Some(id);
    success(&store, &c, Some(resource("b", json!({"vlan":30}))), vec![]);
    assert!(store.expected(&c.scope, c.kind, "a").unwrap().is_none());
    assert_eq!(
        store
            .expected_at(&c.scope, c.address.as_deref(), c.kind, "b")
            .unwrap()
            .unwrap()
            .netman_id,
        legacy.netman_id
    );
}
