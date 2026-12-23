use super::*;
use crate::{
    adapter::GuardFinding,
    error::{Delivery, VendorError},
    pipeline::{Intent, Status},
    store::{Action, DbKey, Interface, NewChange, Outcome},
    testing::FakeAdapter,
};
use serde_json::json;

fn settings(v: Value) -> Settings {
    match v {
        Value::Object(map) => map,
        _ => panic!("expected settings object"),
    }
}
fn resource() -> Resource {
    Resource {
        kind: Kind::Networks,
        id: "a".into(),
        name: "Alpha".into(),
        settings: settings(json!({"vlan":20,"upnp":true})),
        official: None,
    }
}
fn origin() -> Origin {
    Origin {
        interface: Interface::Cli,
        os_user: "tester".into(),
        pid: 1,
        client: None,
        actor: None,
        reason: None,
    }
}
fn intent(v: Value) -> Intent {
    Intent {
        operation: "networks_update".into(),
        action: Action::Update,
        kind: Kind::Networks,
        target: Some(resource()),
        patch: settings(v.clone()),
        inputs: v,
        undoes: None,
    }
}
fn setup() -> (Engine, Arc<FakeAdapter>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(Store::open(&dir.path().join("test.db"), &DbKey::from_bytes([9; 32])).unwrap());
    let fake = Arc::new(FakeAdapter::new(vec![resource()]));
    (
        Engine::new(
            Scope {
                controller: "test".into(),
                site: "test".into(),
            },
            fake.clone(),
            store,
        ),
        fake,
        dir,
    )
}
fn writes(fake: &FakeAdapter) -> usize {
    fake.calls
        .lock()
        .unwrap()
        .iter()
        .filter(|s| ["update", "create", "delete"].contains(&s.as_str()))
        .count()
}
fn row(e: &Engine) -> Change {
    e.store.change(1).unwrap().unwrap()
}
fn failure(delivery: Delivery) -> VendorError {
    VendorError::new(delivery, "invented failure")
}
async fn change(e: &Engine, v: Value) -> Result<crate::pipeline::ChangeResult> {
    e.change(intent(v), &ChangeOptions::default(), origin())
        .await
}
#[tokio::test]
async fn update_records_before_after_and_expected() {
    let (e, f, _dir) = setup();
    let r = change(&e, json!({"vlan":30})).await.unwrap();
    assert_eq!(r.status, Status::Changed);
    let c = row(&e);
    assert_eq!(c.new.before.unwrap().settings["vlan"], 20);
    assert_eq!(c.finish.after.unwrap().settings["vlan"], 30);
    assert_eq!(c.expected_after.unwrap()["vlan"], 30);
    assert_eq!(writes(&f), 1);
}
#[tokio::test]
async fn pending_is_saved_before_sending() {
    let (e, f, _dir) = setup();
    let store = e.store.clone();
    f.before_write(move || {
        assert_eq!(
            store.change(1).unwrap().unwrap().finish.outcome,
            Outcome::Pending
        );
    });
    change(&e, json!({"vlan":30})).await.unwrap();
    assert_eq!(writes(&f), 1);
}
#[tokio::test]
async fn storage_failure_prevents_the_change() {
    let (e, f, _dir) = setup();
    e.store.read_only_for_test(true);
    assert!(matches!(
        change(&e, json!({"vlan":30})).await,
        Err(Error::Storage(_))
    ));
    assert_eq!(writes(&f), 0);
}
#[tokio::test]
async fn dry_run_sends_and_records_nothing() {
    let (e, f, _dir) = setup();
    let r = e
        .change(
            intent(json!({"vlan":30})),
            &ChangeOptions {
                dry_run: true,
                ..Default::default()
            },
            origin(),
        )
        .await
        .unwrap();
    assert_eq!(r.status, Status::DryRun);
    assert_eq!(writes(&f), 0);
    assert!(e.store.change(1).unwrap().is_none());
}
#[tokio::test]
async fn matching_request_is_no_change() {
    let (e, f, _dir) = setup();
    assert_eq!(
        change(&e, json!({"vlan":20})).await.unwrap().status,
        Status::NoChange
    );
    assert_eq!(writes(&f), 0);
    assert!(e.store.change(1).unwrap().is_none());
}
fn seed(e: &Engine) -> NewChange {
    NewChange {
        address: None,
        scope: e.scope.clone(),
        operation: "networks_update".into(),
        action: Action::Update,
        kind: Kind::Networks,
        vendor_id: Some("a".into()),
        name: "Alpha".into(),
        inputs: json!({}),
        requested: settings(json!({"vlan":30})),
        before: Some(resource()),
        existing_ids: vec![],
        origin: origin(),
        forced: false,
        undoes: None,
    }
}
#[tokio::test]
async fn matching_request_updates_differing_expected_state() {
    let (e, f, _dir) = setup();
    e.store
        .record_state_only(&seed(&e), &settings(json!({"vlan":10})))
        .unwrap();
    assert_eq!(
        change(&e, json!({"vlan":20})).await.unwrap().status,
        Status::StateUpdated
    );
    let c = e.store.change(2).unwrap().unwrap();
    assert!(c.state_only);
    assert_eq!(c.expected_after.unwrap()["vlan"], 20);
    assert_eq!(writes(&f), 0);
}
async fn failed(delivery: Delivery) {
    let (e, f, _dir) = setup();
    f.before_write({
        let f = Arc::downgrade(&f);
        move || f.upgrade().unwrap().fail_next(failure(delivery))
    });
    assert_eq!(
        change(&e, json!({"vlan":30}))
            .await
            .unwrap_err()
            .exit_code(),
        1
    );
    assert_eq!(row(&e).finish.outcome, Outcome::Failed);
    assert!(
        e.store
            .expected(&e.scope, Kind::Networks, "a")
            .unwrap()
            .is_none()
    );
    assert_eq!(writes(&f), 1);
}
#[tokio::test]
async fn rejected_change_is_failed() {
    failed(Delivery::Rejected).await;
}
#[tokio::test]
async fn not_sent_change_is_failed() {
    failed(Delivery::NotSent).await;
}
#[tokio::test]
async fn lost_reply_that_landed_settles_as_succeeded() {
    let (e, f, _dir) = setup();
    f.apply_then_fail(failure(Delivery::Unknown));
    assert_eq!(
        change(&e, json!({"vlan":30})).await.unwrap().status,
        Status::Changed
    );
    assert_eq!(row(&e).finish.outcome, Outcome::Succeeded);
    assert_eq!(writes(&f), 1);
}
#[tokio::test]
async fn lost_connection_is_unknown_then_settles() {
    let (e, f, _dir) = setup();
    f.before_write({
        let f = Arc::downgrade(&f);
        move || {
            let f = f.upgrade().unwrap();
            f.fail_next(failure(Delivery::Unknown));
            f.offline_after_write();
        }
    });
    assert_eq!(
        change(&e, json!({"vlan":30}))
            .await
            .unwrap_err()
            .exit_code(),
        5
    );
    assert_eq!(row(&e).finish.outcome, Outcome::Unknown);
    f.go_online();
    assert_eq!(e.settle().await.unwrap().settled, Vec::<String>::new());
    let e = e.with_settle_delay(Duration::ZERO);
    assert_eq!(e.settle().await.unwrap().settled, ["chg_0001"]);
    assert_eq!(row(&e).finish.outcome, Outcome::Failed);
    assert_eq!(writes(&f), 1);
}
#[tokio::test]
async fn unclear_state_stays_unknown() {
    let (e, f, _dir) = setup();
    let mut c = seed(&e);
    c.before
        .as_mut()
        .unwrap()
        .settings
        .insert("vlan".into(), json!(10));
    e.store.insert_pending(&c).unwrap();
    assert_eq!(
        e.with_settle_delay(Duration::ZERO)
            .settle()
            .await
            .unwrap()
            .settled,
        Vec::<String>::new()
    );
    assert_eq!(writes(&f), 0);
}
#[tokio::test]
async fn old_unknown_does_not_disable_guard() {
    let (e, f, _dir) = setup();
    let e = e.with_settle_delay(Duration::ZERO);
    let mut c = seed(&e);
    c.before
        .as_mut()
        .unwrap()
        .settings
        .insert("vlan".into(), json!(10));
    e.store.insert_pending(&c).unwrap();
    f.set_guard(GuardFinding::Risky(vec!["risk".into()]));
    assert!(matches!(
        change(&e, json!({"vlan":40})).await,
        Err(Error::Refused { .. })
    ));
    f.set_guard(GuardFinding::Safe);
    let r = change(&e, json!({"vlan":40})).await.unwrap();
    assert!(r.warnings.iter().any(|w| w.contains("chg_0001")));
    assert_eq!(row(&e).finish.outcome, Outcome::Unknown);
}
#[tokio::test]
async fn pending_from_an_earlier_run_is_settled_at_start() {
    let (e, f, _dir) = setup();
    let mut c = seed(&e);
    c.requested = settings(json!({"vlan":20}));
    e.store.insert_pending(&c).unwrap();
    assert_eq!(e.settle().await.unwrap().settled, ["chg_0001"]);
    assert_eq!(row(&e).finish.outcome, Outcome::Succeeded);
    assert_eq!(writes(&f), 0);
}
#[tokio::test]
async fn dropped_fields_are_side_effects() {
    let (e, f, _dir) = setup();
    f.drop_on_update(&["upnp"]);
    let r = change(&e, json!({"vlan":30})).await.unwrap();
    assert_eq!(r.side_effects[0].path, "upnp");
    assert_eq!(row(&e).expected_after.unwrap()["upnp"], true);
    assert_eq!(writes(&f), 1);
}
#[tokio::test]
async fn risky_change_is_refused_without_force() {
    let (e, f, _dir) = setup();
    f.set_guard(GuardFinding::Risky(vec!["risk".into()]));
    assert_eq!(
        change(&e, json!({"vlan":30}))
            .await
            .unwrap_err()
            .exit_code(),
        6
    );
    assert!(e.store.change(1).unwrap().is_none());
    assert_eq!(writes(&f), 0);
    assert_eq!(
        e.change(
            intent(json!({"vlan":30})),
            &ChangeOptions {
                force: true,
                ..Default::default()
            },
            origin()
        )
        .await
        .unwrap()
        .status,
        Status::Changed
    );
    assert!(row(&e).new.forced);
    assert_eq!(writes(&f), 1);
}
#[tokio::test]
async fn unknown_path_warns_and_proceeds() {
    let (e, f, _dir) = setup();
    f.set_guard(GuardFinding::PathUnknown("unknown path".into()));
    assert_eq!(
        change(&e, json!({"vlan":30})).await.unwrap().warnings,
        ["unknown path"]
    );
    assert_eq!(writes(&f), 1);
}
#[tokio::test]
async fn second_writer_waits_then_times_out() {
    let (e, f, _dir) = setup();
    let e = e.with_change_wait(Duration::from_millis(50));
    let _lock = e.drain.lock.lock().await;
    assert!(matches!(
        change(&e, json!({"vlan":30})).await,
        Err(Error::LockTimeout { .. })
    ));
    assert_eq!(writes(&f), 0);
}
#[tokio::test]
async fn create_with_lost_reply_is_found_by_name() {
    let (e, f, _dir) = setup();
    let mut i = intent(json!({"name":"Beta"}));
    i.action = Action::Create;
    i.target = None;
    f.apply_then_fail(failure(Delivery::Unknown));
    let r = e
        .change(i, &ChangeOptions::default(), origin())
        .await
        .unwrap();
    assert_eq!(r.status, Status::Changed);
    assert_eq!(row(&e).finish.after.unwrap().name, "Beta");
    assert!(row(&e).matched_by_name);
    assert_eq!(writes(&f), 1);
    let result = undo(&e, 1, ChangeOptions::default()).await.unwrap();
    assert!(
        result
            .warnings
            .iter()
            .any(|w| w.contains("matched by name"))
    );
}
#[tokio::test]
async fn secrets_never_reach_results_or_inputs() {
    let (e, f, _dir) = setup();
    let secret = "hunter2";
    let r = change(&e, json!({"x_pass":secret})).await.unwrap();
    assert!(!json!(r).to_string().contains(secret));
    assert!(!row(&e).new.inputs.to_string().contains(secret));
    assert_eq!(row(&e).new.requested["x_pass"], secret);
    assert_eq!(writes(&f), 1);
}

#[tokio::test]
async fn redacted_patch_is_rejected_at_any_depth() {
    let (e, f, _dir) = setup();
    let err = change(&e, json!({"nested":[{"field":"[redacted]"}]}))
        .await
        .unwrap_err();
    assert!(matches!(err,Error::Usage(message) if message.contains("nested[0].field")));
    assert_eq!(writes(&f), 0);
    assert!(e.store.change(1).unwrap().is_none());
}
#[tokio::test]
async fn confirmed_write_with_failed_readback_is_succeeded() {
    let (e, f, _dir) = setup();
    f.offline_after_write();
    let r = change(&e, json!({"vlan":30})).await.unwrap();
    assert_eq!(r.status, Status::Changed);
    assert!(r.warnings.iter().any(|w| w.contains("side effects")));
    assert_eq!(serde_json::to_value(&r).unwrap()["resource_id"], "a");
    assert!(row(&e).finish.after.is_none());
    assert_eq!(
        serde_json::to_value(row(&e)).unwrap()["finish"]["side_effects_unknown"],
        true
    );
    assert_eq!(row(&e).finish.outcome, Outcome::Succeeded);
    assert_eq!(row(&e).expected_after.unwrap()["vlan"], 30);
    assert_eq!(writes(&f), 1);
}
#[tokio::test]
async fn ignored_requested_field_warns() {
    let (e, f, _dir) = setup();
    f.drop_on_update(&["vlan"]);
    let r = change(&e, json!({"vlan":30})).await.unwrap();
    assert!(r.warnings.iter().any(|w| w.contains("vlan")));
    assert_eq!(writes(&f), 1);
}
#[tokio::test]
async fn failed_finish_preserves_pending_row() {
    let (e, f, _dir) = setup();
    let store = e.store.clone();
    f.before_write(move || store.read_only_for_test(true));
    let err = change(&e, json!({"vlan":30})).await.unwrap_err();
    assert_eq!(err.exit_code(), 5);
    assert!(err.to_string().contains("chg_0001"));
    assert!(err.to_string().contains("could not be stored"));
    assert_eq!(row(&e).finish.outcome, Outcome::Pending);
    e.store.read_only_for_test(false);
    assert_eq!(e.settle().await.unwrap().settled, ["chg_0001"]);
    assert_eq!(writes(&f), 1);
}
#[tokio::test]
async fn target_is_reread_and_missing_target_is_not_recorded() {
    let (e, f, _dir) = setup();
    let current = resource();
    f.update(&current, &settings(json!({"vlan":30})))
        .await
        .unwrap();
    assert_eq!(
        change(&e, json!({"vlan":30})).await.unwrap().status,
        Status::NoChange
    );
    f.delete(&current).await.unwrap();
    assert!(matches!(
        change(&e, json!({"vlan":40})).await,
        Err(Error::NotFound(_))
    ));
    assert!(e.store.change(1).unwrap().is_none());
    assert_eq!(writes(&f), 2);
}
#[tokio::test]
async fn vendor_error_text_is_scrubbed() {
    let (e, f, _dir) = setup();
    let secret = "invented-secret-value";
    f.before_write({
        let f = Arc::downgrade(&f);
        move || {
            f.upgrade().unwrap().fail_next(VendorError::new(
                Delivery::Rejected,
                format!("rejected {secret}"),
            ));
        }
    });
    let err = change(&e, json!({"x_pass":secret})).await.unwrap_err();
    assert!(!err.to_string().contains(secret));
    assert!(!row(&e).finish.error.unwrap().contains(secret));
    assert_eq!(writes(&f), 1);
}
#[tokio::test]
async fn ambiguous_create_stays_unknown() {
    let (e, f, _dir) = setup();
    let mut c = seed(&e);
    c.action = Action::Create;
    c.vendor_id = None;
    c.before = None;
    c.name = "Beta".into();
    c.requested = settings(json!({"name":"Beta"}));
    e.store.insert_pending(&c).unwrap();
    for _ in 0..2 {
        f.create(Kind::Networks, &c.requested).await.unwrap();
    }
    assert_eq!(
        e.with_settle_delay(Duration::ZERO)
            .settle()
            .await
            .unwrap()
            .settled,
        Vec::<String>::new()
    );
    assert_eq!(writes(&f), 2);
}

#[tokio::test]
async fn lost_reply_before_application_stays_unknown_until_delay() {
    let (e, f, _dir) = setup();
    f.before_write({
        let f = Arc::downgrade(&f);
        move || f.upgrade().unwrap().fail_next(failure(Delivery::Unknown))
    });
    assert_eq!(
        change(&e, json!({"vlan":30}))
            .await
            .unwrap_err()
            .exit_code(),
        5
    );
    assert_eq!(row(&e).finish.outcome, Outcome::Unknown);
    assert_eq!(e.settle().await.unwrap().settled, Vec::<String>::new());
    assert_eq!(
        e.with_settle_delay(Duration::ZERO)
            .settle()
            .await
            .unwrap()
            .settled,
        ["chg_0001"]
    );
    assert_eq!(writes(&f), 1);
}

#[tokio::test]
async fn lost_connection_after_application_settles_succeeded() {
    let (e, f, _dir) = setup();
    f.apply_then_fail(failure(Delivery::Unknown));
    f.offline_after_write();
    assert_eq!(
        change(&e, json!({"vlan":30}))
            .await
            .unwrap_err()
            .exit_code(),
        5
    );
    assert_eq!(row(&e).finish.outcome, Outcome::Unknown);
    f.go_online();
    assert_eq!(e.settle().await.unwrap().settled, ["chg_0001"]);
    assert_eq!(row(&e).finish.outcome, Outcome::Succeeded);
    assert_eq!(writes(&f), 1);
}

#[tokio::test]
async fn volatile_fields_never_enter_guard_send_or_store() {
    let (e, f, _dir) = setup();
    f.replace_settings(
        "a",
        settings(json!({"vlan":20,"stat_old":1,"nested":[{"stat_rx":2,"keep":true}]})),
    );
    let r = change(
        &e,
        json!({"vlan":30,"stat_new":3,"nested":[{"stat_tx":4,"keep":false}]}),
    )
    .await
    .unwrap();
    assert_eq!(r.status, Status::Changed);
    let expected = settings(json!({"vlan":30,"nested":[{"keep":false}]}));
    assert_eq!(f.last_guard_patch(), expected);
    assert_eq!(f.last_write_patch(), expected);
    assert!(!json!(row(&e)).to_string().contains("stat_"));
    assert_eq!(writes(&f), 1);
}
#[tokio::test]
async fn volatile_only_patch_is_usage_error() {
    let (e, f, _dir) = setup();
    let err = change(&e, json!({"nested":{"stat_rx":1},"stat_tx":2}))
        .await
        .unwrap_err();
    assert!(matches!(err,Error::Usage(s) if s.contains("stat_rx") && s.contains("stat_tx")));
    assert_eq!(writes(&f), 0);
    assert!(e.store.change(1).unwrap().is_none());
}
#[tokio::test]
async fn ordinary_values_survive_secret_redaction() {
    let (e, f, _dir) = setup();
    let short = "a";
    let long = "invented-value";
    let r=change(&e,json!({"x_has_ssh_hostkey":true,"x_number":20,"x_short":short,"x_long":long,"label":"data","enabled":true,"count":20})).await.unwrap();
    let v = json!(r);
    assert_eq!(v["resource"]["settings"]["enabled"], true);
    assert_eq!(v["resource"]["settings"]["count"], 20);
    assert_eq!(v["resource"]["settings"]["label"], "data");
    assert_eq!(v["resource"]["settings"]["x_short"], "[redacted]");
    assert!(!v.to_string().contains(long));
    assert_eq!(row(&e).new.inputs["enabled"], true);
    assert_eq!(writes(&f), 1);
}
#[tokio::test]
async fn short_patch_secret_in_vendor_message_is_hidden() {
    let (e, f, _dir) = setup();
    let short = "ab";
    f.before_write({
        let f = Arc::downgrade(&f);
        move || {
            f.upgrade().unwrap().fail_next(VendorError::new(
                Delivery::Rejected,
                format!("refused {short} value"),
            ));
        }
    });
    let err = change(&e, json!({"x_short":short})).await.unwrap_err();
    assert!(!err.to_string().contains("refused"));
    assert!(!row(&e).finish.error.unwrap().contains("refused"));
    assert_eq!(writes(&f), 1);
}
#[tokio::test]
async fn unreadable_old_change_warns_and_other_rows_settle() {
    let (e, f, _dir) = setup();
    let mut old = seed(&e);
    old.vendor_id = Some("b".into());
    e.store.insert_pending(&old).unwrap();
    let mut landed = seed(&e);
    landed.vendor_id = Some("c".into());
    landed.requested = settings(json!({"vlan":30}));
    f.add_resource(Resource {
        id: "c".into(),
        settings: landed.requested.clone(),
        ..resource()
    });
    e.store.insert_pending(&landed).unwrap();
    f.fail_get_for("b");
    let r = change(&e, json!({"vlan":40})).await.unwrap();
    assert!(r.warnings.iter().any(|w| w.contains("chg_0001")));
    assert_eq!(row(&e).finish.outcome, Outcome::Pending);
    assert_eq!(
        e.store.change(2).unwrap().unwrap().finish.outcome,
        Outcome::Succeeded
    );
    assert_eq!(writes(&f), 1);
}
#[tokio::test]
async fn unresolved_same_target_requires_force() {
    let (e, f, _dir) = setup();
    e.store.insert_pending(&seed(&e)).unwrap();
    let err = change(&e, json!({"vlan":40})).await.unwrap_err();
    assert!(err.to_string().contains("chg_0001"));
    assert_eq!(writes(&f), 0);
    let r = e
        .change(
            intent(json!({"vlan":40})),
            &ChangeOptions {
                force: true,
                ..Default::default()
            },
            origin(),
        )
        .await
        .unwrap();
    assert!(r.warnings.iter().any(|w| w.contains("chg_0001")));
    assert_eq!(writes(&f), 1);
    change(&e, json!({"vlan":50})).await.unwrap();
    assert_eq!(writes(&f), 2);
}
async fn wrong_readback(action: Action) {
    let (e, f, _dir) = setup();
    let mut i = intent(json!({"name":"Beta","vlan":30}));
    i.action = action;
    if action == Action::Create {
        i.target = None;
    }
    f.wrong_readback_after_write();
    let err = e
        .change(i, &ChangeOptions::default(), origin())
        .await
        .unwrap_err();
    assert_eq!(err.exit_code(), 5);
    assert!(
        err.details()["warnings"]
            .as_array()
            .is_some_and(|w| !w.is_empty())
    );
    let c = row(&e);
    assert_eq!(c.finish.outcome, Outcome::Unknown);
    assert!(c.expected_after.is_none());
    if action == Action::Create {
        assert_eq!(c.new.vendor_id.as_deref(), Some("fake-1"));
        f.replace_settings("fake-1", settings(json!({"name":"Renamed","vlan":30})));
        assert_eq!(e.settle().await.unwrap().settled, ["chg_0001"]);
    }
    assert_eq!(writes(&f), 1);
}
#[tokio::test]
async fn confirmed_create_missing_is_unknown() {
    wrong_readback(Action::Create).await;
}
#[tokio::test]
async fn confirmed_update_missing_is_unknown() {
    wrong_readback(Action::Update).await;
}
#[tokio::test]
async fn confirmed_delete_still_present_is_unknown() {
    wrong_readback(Action::Delete).await;
}
#[tokio::test]
async fn delayed_settle_uses_sent_keys_and_preserves_external_edits() {
    let (e, f, _dir) = setup();
    f.apply_then_fail(failure(Delivery::Unknown));
    f.offline_after_write();
    assert_eq!(
        change(&e, json!({"vlan":20,"upnp":false}))
            .await
            .unwrap_err()
            .exit_code(),
        5
    );
    f.go_online();
    f.replace_settings(
        "a",
        settings(json!({"vlan":40,"upnp":false,"extra":"external"})),
    );
    assert_eq!(e.settle().await.unwrap().settled, ["chg_0001"]);
    let c = row(&e);
    assert_eq!(
        c.finish.side_effects,
        Vec::<crate::diff::FieldChange>::new()
    );
    assert_eq!(
        c.expected_after.unwrap(),
        settings(json!({"vlan":40,"upnp":false,"extra":"external"}))
    );
    assert_eq!(writes(&f), 1);
}
#[tokio::test]
async fn delayed_settle_does_not_revert_unrelated_external_edits() {
    let (e, f, _dir) = setup();
    f.apply_then_fail(failure(Delivery::Unknown));
    f.offline_after_write();
    assert_eq!(
        change(&e, json!({"vlan":30}))
            .await
            .unwrap_err()
            .exit_code(),
        5
    );
    f.go_online();
    f.replace_settings("a", settings(json!({"vlan":30,"upnp":false})));
    assert_eq!(e.settle().await.unwrap().settled, ["chg_0001"]);
    let c = row(&e);
    assert_eq!(
        c.finish.side_effects,
        Vec::<crate::diff::FieldChange>::new()
    );
    assert_eq!(c.expected_after.unwrap()["upnp"], false);
    assert_eq!(writes(&f), 1);
}
#[tokio::test]
async fn failed_not_sent_result_storage_error_says_nothing_changed() {
    for delivery in [Delivery::NotSent, Delivery::Rejected] {
        let (e, f, _dir) = setup();
        let store = e.store.clone();
        f.before_write({
            let f = Arc::downgrade(&f);
            move || {
                store.read_only_for_test(true);
                f.upgrade().unwrap().fail_next(failure(delivery));
            }
        });
        let err = change(&e, json!({"vlan":30})).await.unwrap_err();
        assert_eq!(err.exit_code(), 1);
        assert!(err.to_string().contains("nothing was changed"));
        assert_eq!(row(&e).finish.outcome, Outcome::Pending);
        assert_eq!(writes(&f), 1);
    }
}
#[tokio::test]
async fn lost_delete_reply_settles_on_both_sides_of_delay() {
    for landed in [true, false] {
        let (e, f, _dir) = setup();
        let mut i = intent(json!({}));
        i.action = Action::Delete;
        if landed {
            f.apply_then_fail(failure(Delivery::Unknown));
            f.offline_after_write();
        } else {
            f.before_write({
                let f = Arc::downgrade(&f);
                move || f.upgrade().unwrap().fail_next(failure(Delivery::Unknown))
            });
        }
        assert_eq!(
            e.change(i, &ChangeOptions::default(), origin())
                .await
                .unwrap_err()
                .exit_code(),
            5
        );
        f.go_online();
        let settled = e.settle().await.unwrap().settled;
        if landed {
            assert_eq!(settled, ["chg_0001"]);
            assert_eq!(row(&e).finish.outcome, Outcome::Succeeded);
        } else {
            assert_eq!(settled, Vec::<String>::new());
            let e = e.with_settle_delay(Duration::ZERO);
            assert_eq!(e.settle().await.unwrap().settled, ["chg_0001"]);
            assert_eq!(row(&e).finish.outcome, Outcome::Failed);
        }
        assert_eq!(writes(&f), 1);
    }
}

#[tokio::test]
async fn unreadable_same_target_refused_and_settle_reports_warning() {
    let (e, f, _dir) = setup();
    let e = e.with_settle_delay(Duration::ZERO);
    e.store.insert_pending(&seed(&e)).unwrap();
    f.fail_get_for("a");
    let result = e.settle().await.unwrap();
    assert_eq!(result.settled, Vec::<String>::new());
    assert!(result.warnings.iter().any(|w| w.contains("chg_0001")));
    assert_eq!(row(&e).finish.outcome, Outcome::Pending);
    let err = change(&e, json!({"vlan":40})).await.unwrap_err();
    assert!(err.to_string().contains("chg_0001"));
    assert_eq!(writes(&f), 0);
}

#[tokio::test]
async fn unresolved_create_name_requires_force() {
    let (e, f, _dir) = setup();
    let mut old = seed(&e);
    old.action = Action::Create;
    old.before = None;
    old.vendor_id = None;
    old.name = "Beta".into();
    old.requested = settings(json!({"name":"Beta"}));
    e.store.insert_pending(&old).unwrap();
    let mut i = intent(json!({"name":"Beta"}));
    i.action = Action::Create;
    i.target = None;
    let err = e
        .change(i, &ChangeOptions::default(), origin())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("chg_0001"));
    assert_eq!(writes(&f), 0);
}

#[tokio::test]
async fn unchanged_requested_field_is_still_a_side_effect_if_it_changes() {
    let (e, f, _dir) = setup();
    f.drop_on_update(&["upnp"]);
    let r = change(&e, json!({"vlan":30,"upnp":true})).await.unwrap();
    assert_eq!(r.side_effects[0].path, "upnp");
    assert_eq!(f.last_write_patch(), settings(json!({"vlan":30})));
    assert_eq!(row(&e).expected_after.unwrap()["upnp"], true);
    assert_eq!(writes(&f), 1);
}

#[tokio::test]
async fn volatile_fields_do_not_turn_matching_patch_into_write() {
    let (e, f, _dir) = setup();
    let r = change(&e, json!({"vlan":20,"stat_rx":99})).await.unwrap();
    assert_eq!(r.status, Status::NoChange);
    assert!(e.store.change(1).unwrap().is_none());
    assert_eq!(writes(&f), 0);
}

#[tokio::test]
async fn delayed_settle_updates_all_requested_keys_in_tracked_expected_state() {
    let (e, f, _dir) = setup();
    e.store
        .record_state_only(
            &seed(&e),
            &settings(json!({"vlan":10,"upnp":true,"extra":"tracked"})),
        )
        .unwrap();
    f.apply_then_fail(failure(Delivery::Unknown));
    f.offline_after_write();
    assert_eq!(
        change(&e, json!({"vlan":20,"upnp":false}))
            .await
            .unwrap_err()
            .exit_code(),
        5
    );
    f.go_online();
    f.replace_settings(
        "a",
        settings(json!({"vlan":40,"upnp":false,"extra":"external"})),
    );
    assert_eq!(e.settle().await.unwrap().settled, ["chg_0002"]);
    let c = e.store.change(2).unwrap().unwrap();
    assert_eq!(
        c.expected_after.unwrap(),
        settings(json!({"vlan":20,"upnp":false,"extra":"tracked"}))
    );
    assert_eq!(
        c.finish.side_effects,
        Vec::<crate::diff::FieldChange>::new()
    );
    assert_eq!(writes(&f), 1);
}

#[tokio::test]
async fn key_removed_mid_change_finishes_and_records() {
    let (e, f, _dir) = setup();
    let (entered, release) = f.pause_next_write();
    let operation = tokio::spawn({
        let e = e.clone();
        async move { change(&e, json!({"vlan":30})).await }
    });
    entered.notified().await;
    e.stop_accepting();
    assert!(!e.finish_current(Duration::from_millis(10)).await);
    release.notify_one();
    assert_eq!(operation.await.unwrap().unwrap().status, Status::Changed);
    assert!(e.finish_current(Duration::from_secs(1)).await);
    assert_eq!(row(&e).finish.outcome, Outcome::Succeeded);
    assert_eq!(writes(&f), 1);
}

#[tokio::test]
async fn a_dropped_caller_does_not_cancel_a_change() {
    let (e, f, _dir) = setup();
    let (entered, release) = f.pause_readback();
    let operation = tokio::spawn({
        let e = e.clone();
        async move { change(&e, json!({"vlan":30})).await }
    });
    entered.notified().await;
    operation.abort();
    assert!(operation.await.unwrap_err().is_cancelled());
    f.replace_settings("a", settings(json!({"vlan":40,"upnp":true})));
    release.notify_one();
    assert!(e.finish_current(Duration::from_secs(1)).await);
    assert_eq!(row(&e).finish.outcome, Outcome::Succeeded);
    assert_eq!(row(&e).finish.after.unwrap().settings["vlan"], 40);
    assert_eq!(writes(&f), 1);
}

#[tokio::test]
async fn key_removed_refuses_queued_changes() {
    let (e, f, _dir) = setup();
    let (entered, release) = f.pause_next_write();
    let first = tokio::spawn({
        let e = e.clone();
        async move { change(&e, json!({"vlan":30})).await }
    });
    entered.notified().await;
    let second = tokio::spawn({
        let e = e.clone();
        async move { change(&e, json!({"vlan":40})).await }
    });
    tokio::task::yield_now().await;
    assert!(!second.is_finished());
    e.stop_accepting();
    assert!(matches!(second.await.unwrap(), Err(Error::Locked(_))));
    release.notify_one();
    first.await.unwrap().unwrap();
    assert!(matches!(
        change(&e, json!({"vlan":50})).await,
        Err(Error::Locked(_))
    ));
    assert_eq!(writes(&f), 1);
    assert!(e.store.change(2).unwrap().is_none());
}

#[tokio::test]
async fn volatile_only_array_element_refuses_patch() {
    let (e, f, _dir) = setup();
    assert!(
        matches!(change(&e,json!({"entries":[{"name":"keep"},{"stat_rx":1}]})).await,Err(Error::Usage(message)) if message.contains("stat_rx"))
    );
    assert_eq!(writes(&f), 0);
    assert!(e.store.change(1).unwrap().is_none());
}

#[tokio::test]
async fn history_reads_settle_and_clear_send_error() {
    for tool in ["changes_list", "changes_show"] {
        let (e, f, _dir) = setup();
        f.apply_then_fail(failure(Delivery::Unknown));
        f.offline_after_write();
        assert!(matches!(
            change(&e, json!({"vlan":30})).await,
            Err(Error::OutcomeUnknown { .. })
        ));
        assert!(row(&e).finish.error.is_some());
        f.go_online();
        let inputs = if tool == "changes_show" {
            json!({"target":"chg_0001"})
        } else {
            json!({})
        };
        e.execute(
            crate::catalog::find(tool).unwrap(),
            Request {
                inputs: settings(inputs),
                options: ChangeOptions::default(),
                origin: origin(),
            },
        )
        .await
        .unwrap();
        assert_eq!(row(&e).finish.outcome, Outcome::Succeeded);
        assert!(row(&e).finish.error.is_none());
        assert_eq!(writes(&f), 1);
    }
}

#[tokio::test]
async fn history_reads_stay_available_when_settling_is_busy_or_offline() {
    let (e, f, _dir) = setup();
    e.store.insert_pending(&seed(&e)).unwrap();
    let lock = e.drain.lock.lock().await;
    for tool in ["changes_list", "changes_show"] {
        let inputs = if tool == "changes_show" {
            json!({"target":"chg_0001"})
        } else {
            json!({})
        };
        tokio::time::timeout(
            Duration::from_millis(500),
            e.execute(
                crate::catalog::find(tool).unwrap(),
                Request {
                    inputs: settings(inputs),
                    options: ChangeOptions::default(),
                    origin: origin(),
                },
            ),
        )
        .await
        .unwrap()
        .unwrap();
    }
    drop(lock);
    f.go_offline();
    for tool in ["changes_list", "changes_show"] {
        let inputs = if tool == "changes_show" {
            json!({"target":"chg_0001"})
        } else {
            json!({})
        };
        tokio::time::timeout(
            Duration::from_millis(500),
            e.execute(
                crate::catalog::find(tool).unwrap(),
                Request {
                    inputs: settings(inputs),
                    options: ChangeOptions::default(),
                    origin: origin(),
                },
            ),
        )
        .await
        .unwrap()
        .unwrap();
    }
    assert!(matches!(
        row(&e).finish.outcome,
        Outcome::Pending | Outcome::Unknown
    ));
    assert_eq!(writes(&f), 0);
}

#[tokio::test]
async fn stop_wins_before_send_transition() {
    let (e, f, _dir) = setup();
    let (entered, release) = e.drain.pause_before_send();
    let operation = tokio::spawn({
        let e = e.clone();
        async move { change(&e, json!({"vlan":30})).await }
    });
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    e.stop_accepting();
    release.notify_one();
    assert!(matches!(operation.await.unwrap(), Err(Error::Locked(_))));
    assert!(e.finish_current(Duration::from_secs(1)).await);
    assert!(e.store.change(1).unwrap().is_none());
    assert_eq!(writes(&f), 0);
}

#[tokio::test]
async fn send_transition_wins_before_stop() {
    let (e, f, _dir) = setup();
    let (entered, release) = e.drain.pause_after_send_transition();
    let operation = tokio::spawn({
        let e = e.clone();
        async move { change(&e, json!({"vlan":30})).await }
    });
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    assert!(e.store.change(1).unwrap().is_none());
    e.stop_accepting();
    assert!(!e.finish_current(Duration::from_millis(10)).await);
    release.notify_one();
    assert_eq!(operation.await.unwrap().unwrap().status, Status::Changed);
    assert!(e.finish_current(Duration::from_secs(1)).await);
    assert_eq!(row(&e).finish.outcome, Outcome::Succeeded);
    assert_eq!(writes(&f), 1);
}

#[tokio::test]
async fn slow_history_settlement_times_out_and_releases_lock() {
    for tool in ["changes_list", "changes_show"] {
        let (e, f, _dir) = setup();
        e.store.insert_pending(&seed(&e)).unwrap();
        let (entered, _release) = f.pause_next_get();
        let inputs = if tool == "changes_show" {
            json!({"target":"chg_0001"})
        } else {
            json!({})
        };
        let read = e.execute(
            crate::catalog::find(tool).unwrap(),
            Request {
                inputs: settings(inputs),
                options: ChangeOptions::default(),
                origin: origin(),
            },
        );
        tokio::time::timeout(Duration::from_secs(3), read)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_millis(50), entered.notified())
            .await
            .unwrap();
        assert!(e.drain.lock.try_lock().is_ok());
        assert_eq!(row(&e).finish.outcome, Outcome::Pending);
        assert_eq!(writes(&f), 0);
    }
}

async fn undo(
    e: &Engine,
    id: i64,
    options: ChangeOptions,
) -> Result<crate::pipeline::ChangeResult> {
    e.undo(id, &options, origin()).await
}

#[tokio::test]
async fn undo_update_restores_only_altered_fields() {
    let (e, f, _dir) = setup();
    change(&e, json!({"vlan":30})).await.unwrap();
    change(&e, json!({"name":"Later"})).await.unwrap();
    undo(&e, 1, ChangeOptions::default()).await.unwrap();
    assert_eq!(f.last_write_patch(), settings(json!({"vlan":20})));
    assert_eq!(e.resolve(Kind::Networks, "a").await.unwrap().name, "Later");
}

#[tokio::test]
async fn undo_restores_side_effects() {
    let (e, f, _dir) = setup();
    f.drop_on_update(&["upnp"]);
    change(&e, json!({"vlan":30})).await.unwrap();
    f.drop_on_update(&[]);
    undo(&e, 1, ChangeOptions::default()).await.unwrap();
    assert_eq!(
        f.last_write_patch(),
        settings(json!({"vlan":20,"upnp":true}))
    );
}

#[tokio::test]
async fn undo_create_deletes() {
    let (e, f, _dir) = setup();
    let mut i = intent(json!({"name":"Created","vlan":30}));
    i.action = Action::Create;
    i.target = None;
    e.change(i, &ChangeOptions::default(), origin())
        .await
        .unwrap();
    let id = row(&e).new.vendor_id.unwrap();
    undo(&e, 1, ChangeOptions::default()).await.unwrap();
    assert!(f.get(Kind::Networks, &id).await.unwrap().is_none());
    assert_eq!(writes(&f), 2);
}

#[tokio::test]
async fn undo_delete_recreates_and_warns_about_references() {
    let (e, f, _dir) = setup();
    f.replace_settings("a", settings(json!({"name":"Alpha","id":"a","vlan":20})));
    let mut i = intent(json!({}));
    i.action = Action::Delete;
    e.change(i, &ChangeOptions::default(), origin())
        .await
        .unwrap();
    let old = e
        .store
        .expected(&e.scope, Kind::Networks, "a")
        .unwrap()
        .unwrap();
    let r = undo(&e, 1, ChangeOptions::default()).await.unwrap();
    let new = e.resolve(Kind::Networks, "Alpha").await.unwrap();
    assert_ne!(new.id, "a");
    assert_eq!(json!(&r)["resource_id"], new.id);
    assert!(!new.settings.contains_key("id"));
    assert_eq!(
        e.store
            .expected(&e.scope, Kind::Networks, &new.id)
            .unwrap()
            .unwrap()
            .netman_id,
        old.netman_id
    );
    assert!(r.warnings.iter().any(|w| w.contains("references")));
}

#[tokio::test]
async fn undo_delete_keeps_recreated_id_when_readback_fails() {
    let (e, f, _dir) = setup();
    f.replace_settings("a", settings(json!({"name":"Alpha","vlan":20})));
    let mut i = intent(json!({}));
    i.action = Action::Delete;
    e.change(i, &ChangeOptions::default(), origin())
        .await
        .unwrap();
    f.offline_after_write();
    let result = undo(&e, 1, ChangeOptions::default()).await.unwrap();
    let recorded = e.store.change(2).unwrap().unwrap();
    let id = recorded.new.vendor_id.unwrap();
    assert_ne!(id, "a");
    assert_eq!(json!(&result)["resource_id"], id);
    assert!(result.resource.is_none());
    assert!(
        result
            .warnings
            .iter()
            .any(|w| w.contains("Read-back failed"))
    );
    assert_eq!(writes(&f), 2);
}

#[tokio::test]
async fn undo_stops_on_conflict() {
    let (e, f, _dir) = setup();
    change(&e, json!({"vlan":30})).await.unwrap();
    change(&e, json!({"vlan":40})).await.unwrap();
    let err = undo(&e, 1, ChangeOptions::default()).await.unwrap_err();
    assert_eq!(err.exit_code(), 4);
    assert!(matches!(err,Error::Conflict{fields} if fields == ["vlan"]));
    assert_eq!(writes(&f), 2);
    undo(
        &e,
        1,
        ChangeOptions {
            overwrite: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(f.last_write_patch(), settings(json!({"vlan":20})));
}

#[tokio::test]
async fn force_does_not_override_a_conflict() {
    let (e, f, _dir) = setup();
    change(&e, json!({"vlan":30})).await.unwrap();
    change(&e, json!({"vlan":40})).await.unwrap();
    assert!(matches!(
        undo(
            &e,
            1,
            ChangeOptions {
                force: true,
                ..Default::default()
            }
        )
        .await,
        Err(Error::Conflict { .. })
    ));
    assert_eq!(writes(&f), 2);
}

#[tokio::test]
async fn overwrite_does_not_override_the_guard() {
    let (e, f, _dir) = setup();
    change(&e, json!({"vlan":30})).await.unwrap();
    f.set_guard(GuardFinding::Risky(vec!["test path".into()]));
    assert!(matches!(
        undo(
            &e,
            1,
            ChangeOptions {
                overwrite: true,
                ..Default::default()
            }
        )
        .await,
        Err(Error::Refused { .. })
    ));
    assert_eq!(writes(&f), 1);
}

#[tokio::test]
async fn undo_can_itself_be_undone() {
    let (e, f, _dir) = setup();
    change(&e, json!({"vlan":30})).await.unwrap();
    undo(&e, 1, ChangeOptions::default()).await.unwrap();
    assert!(
        matches!(undo(&e,1,ChangeOptions::default()).await,Err(Error::Usage(m)) if m.contains("chg_0002"))
    );
    undo(&e, 2, ChangeOptions::default()).await.unwrap();
    assert_eq!(f.last_write_patch(), settings(json!({"vlan":30})));
    assert_eq!(e.store.change(3).unwrap().unwrap().new.undoes, Some(2));
}

#[tokio::test]
async fn failed_or_unknown_changes_cannot_be_undone() {
    for outcome in [Outcome::Failed, Outcome::Unknown] {
        let (e, f, _dir) = setup();
        let id = e.store.insert_pending(&seed(&e)).unwrap();
        e.store
            .finish(
                id,
                &crate::store::Finish {
                    side_effects_unknown: None,
                    outcome,
                    after: None,
                    side_effects: vec![],
                    error: None,
                },
            )
            .unwrap();
        f.go_offline();
        assert!(
            matches!(undo(&e,id,ChangeOptions::default()).await,Err(Error::Usage(m)) if m.to_lowercase().contains(&format!("{outcome:?}").to_lowercase()))
        );
        assert_eq!(writes(&f), 0);
    }
}

#[tokio::test]
async fn undo_state_only_restores_expected_without_a_write() {
    let (e, f, _dir) = setup();
    e.store
        .record_state_only(&seed(&e), &settings(json!({"vlan":10})))
        .unwrap();
    change(&e, json!({"vlan":20})).await.unwrap();
    let r = undo(&e, 2, ChangeOptions::default()).await.unwrap();
    assert_eq!(r.status, Status::StateUpdated);
    assert_eq!(
        e.store
            .expected(&e.scope, Kind::Networks, "a")
            .unwrap()
            .unwrap()
            .settings
            .unwrap()["vlan"],
        10
    );
    assert_eq!(writes(&f), 0);
}

#[tokio::test]
async fn a_field_that_did_not_exist_before_is_reported() {
    let (e, f, _dir) = setup();
    change(&e, json!({"vlan":30,"x":1})).await.unwrap();
    let r = undo(&e, 1, ChangeOptions::default()).await.unwrap();
    assert!(r.warnings.iter().any(|w| w.contains("field x")));
    assert_eq!(f.last_write_patch(), settings(json!({"vlan":20})));
}

#[tokio::test]
async fn undo_conflict_is_checked_after_waiting_for_change_lock() {
    let (e, f, _dir) = setup();
    change(&e, json!({"vlan":30})).await.unwrap();
    let (entered, release) = f.pause_next_write();
    let worker = e.clone();
    let later = tokio::spawn(async move { change(&worker, json!({"vlan":40})).await });
    entered.notified().await;
    let waiting = e.drain.watch_lock_wait();
    let calls = f.calls.lock().unwrap().len();
    let worker = e.clone();
    let undoer = tokio::spawn(async move { undo(&worker, 1, ChangeOptions::default()).await });
    tokio::time::timeout(Duration::from_secs(2), waiting.notified())
        .await
        .unwrap();
    assert_eq!(
        f.calls.lock().unwrap().len(),
        calls,
        "undo read the adapter before acquiring the change lock"
    );
    release.notify_one();
    later.await.unwrap().unwrap();
    assert!(matches!(undoer.await.unwrap(),Err(Error::Conflict{fields}) if fields == ["vlan"]));
    assert_eq!(writes(&f), 2);
}

#[tokio::test]
async fn undo_already_restored_does_not_write_or_adopt() {
    let (e, f, _dir) = setup();
    change(&e, json!({"vlan":30})).await.unwrap();
    f.replace_settings("a", settings(json!({"vlan":20,"upnp":true})));
    assert_eq!(
        undo(&e, 1, ChangeOptions::default()).await.unwrap().status,
        Status::NoChange
    );
    assert_eq!(writes(&f), 1);
    assert!(e.store.change(2).unwrap().is_none());
}

#[tokio::test]
async fn undo_delete_refuses_duplicate_even_with_overwrite() {
    let (e, f, _dir) = setup();
    let mut i = intent(json!({}));
    i.action = Action::Delete;
    e.change(i, &ChangeOptions::default(), origin())
        .await
        .unwrap();
    f.add_resource(resource());
    assert!(
        matches!(undo(&e,1,ChangeOptions{overwrite:true,..Default::default()}).await,Err(Error::Conflict{fields}) if fields == ["name"])
    );
    assert_eq!(writes(&f), 1);
}

#[tokio::test]
async fn undo_catalog_and_history_agree_on_undoable() {
    let (e, _f, _dir) = setup();
    let r = change(&e, json!({"vlan":30})).await.unwrap();
    assert!(r.undoable);
    let request = || Request {
        inputs: settings(json!({"target":"chg_0001"})),
        options: ChangeOptions::default(),
        origin: origin(),
    };
    let show = crate::catalog::find("changes_show").unwrap();
    assert_eq!(e.execute(show, request()).await.unwrap()["undoable"], true);
    assert_eq!(
        e.execute(crate::catalog::find("undo").unwrap(), request())
            .await
            .unwrap()["status"],
        "changed"
    );
    assert_eq!(e.execute(show, request()).await.unwrap()["undoable"], false);
    let mut other = e.clone();
    other.scope.site = "other".into();
    assert!(matches!(
        undo(&other, 1, ChangeOptions::default()).await,
        Err(Error::NotFound(_))
    ));
}

#[tokio::test]
async fn undo_without_readback_warns_and_restores_requested_only() {
    let (e, f, _dir) = setup();
    f.offline_after_write();
    change(&e, json!({"vlan":30})).await.unwrap();
    f.go_online();
    let r = undo(&e, 1, ChangeOptions::default()).await.unwrap();
    assert!(
        r.warnings
            .iter()
            .any(|w| w.to_lowercase().contains("side effects"))
    );
    assert_eq!(f.last_write_patch(), settings(json!({"vlan":20})));
}

#[tokio::test]
async fn undo_create_conflicts_if_configured_since_and_warns_if_gone() {
    let (e, f, _dir) = setup();
    let mut i = intent(json!({"name":"Created","vlan":30}));
    i.action = Action::Create;
    i.target = None;
    e.change(i, &ChangeOptions::default(), origin())
        .await
        .unwrap();
    let id = row(&e).new.vendor_id.unwrap();
    f.replace_settings(&id, settings(json!({"name":"Created","vlan":40})));
    assert!(
        matches!(undo(&e,1,ChangeOptions::default()).await,Err(Error::Conflict{fields}) if fields==["vlan"])
    );
    undo(
        &e,
        1,
        ChangeOptions {
            overwrite: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(writes(&f), 2);
    // A separately deleted create has no inverse write.
    let mut i = intent(json!({"name":"Another"}));
    i.action = Action::Create;
    i.target = None;
    e.change(i, &ChangeOptions::default(), origin())
        .await
        .unwrap();
    let mut i = intent(json!({}));
    i.action = Action::Delete;
    i.target = Some(e.resolve(Kind::Networks, "Another").await.unwrap());
    e.change(i, &ChangeOptions::default(), origin())
        .await
        .unwrap();
    let r = undo(&e, 3, ChangeOptions::default()).await.unwrap();
    assert_eq!(r.status, Status::NoChange);
    assert!(r.warnings.iter().any(|w| w.contains("gone")));
    assert_eq!(writes(&f), 4);
}

#[tokio::test]
async fn undo_late_settlement_does_not_restore_unknown_side_effects() {
    let (e, f, _dir) = setup();
    let mut c = seed(&e);
    c.requested = settings(json!({"vlan":30}));
    let id = e.store.insert_pending(&c).unwrap();
    f.replace_settings("a", settings(json!({"vlan":30,"upnp":false})));
    e.settle().await.unwrap();
    assert_eq!(row(&e).settled_late, Some(true));
    let r = undo(&e, id, ChangeOptions::default()).await.unwrap();
    assert!(
        r.warnings
            .iter()
            .any(|w| w.to_lowercase().contains("side effects"))
    );
    assert_eq!(f.last_write_patch(), settings(json!({"vlan":20})));
    assert_eq!(
        e.resolve(Kind::Networks, "a").await.unwrap().settings["upnp"],
        false
    );
}

#[tokio::test]
async fn undo_recreates_with_stored_secret_but_hides_it_in_result() {
    let (e, f, _dir) = setup();
    let secret = "invented-test-value";
    let short = ["p", "in"].concat();
    let note = format!("{secret} {short} pinwheel");
    f.replace_settings(
        "a",
        settings(json!({"name":"Alpha","secret":secret,"x_short":short,"note":note})),
    );
    let mut i = intent(json!({}));
    i.action = Action::Delete;
    e.change(i, &ChangeOptions::default(), origin())
        .await
        .unwrap();
    let result = undo(&e, 1, ChangeOptions::default()).await.unwrap();
    assert_eq!(
        e.resolve(Kind::Networks, "Alpha").await.unwrap().settings["secret"],
        secret
    );
    let restored = e.resolve(Kind::Networks, "Alpha").await.unwrap();
    assert_eq!(restored.settings["x_short"], short);
    assert_eq!(restored.settings["note"], note);
    assert_eq!(
        result.resource.unwrap()["settings"]["note"],
        "[redacted] [redacted] pinwheel"
    );
}

#[tokio::test]
async fn undo_skips_redacted_values() {
    let (e, f, _dir) = setup();
    let secret = "invented-replacement";
    f.replace_settings(
        "a",
        settings(json!({"secret":crate::redact::REDACTED,"vlan":20})),
    );
    change(&e, json!({"secret":secret,"vlan":30}))
        .await
        .unwrap();
    let result = undo(&e, 1, ChangeOptions::default()).await.unwrap();
    assert!(result.warnings.iter().any(|w| w.contains("secret")));
    assert_eq!(f.last_write_patch(), settings(json!({"vlan":20})));
    assert!(!json!(result).to_string().contains(secret));
}

#[tokio::test]
async fn undo_redacted_prior_conflicts_without_leaking_values() {
    let (e, f, _dir) = setup();
    let sent = "invented-sent-value";
    let current = "invented-current-value";
    f.replace_settings(
        "a",
        settings(json!({"secret":crate::redact::REDACTED,"vlan":20})),
    );
    change(&e, json!({"secret":sent,"vlan":30})).await.unwrap();
    f.replace_settings("a", settings(json!({"secret":current,"vlan":30})));
    let err = undo(&e, 1, ChangeOptions::default()).await.unwrap_err();
    assert_eq!(err.details(), json!({"fields":["secret"]}));
    for value in [sent, current] {
        assert!(!err.to_string().contains(value));
        assert!(!err.details().to_string().contains(value));
    }
    assert_eq!(writes(&f), 1);
    let result = undo(
        &e,
        1,
        ChangeOptions {
            overwrite: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(f.last_write_patch(), settings(json!({"vlan":20})));
    assert!(result.warnings.iter().any(|w| w.contains("secret")));
    for value in [sent, current] {
        assert!(!json!(&result).to_string().contains(value));
    }
}

#[tokio::test]
async fn undo_redacted_expected_prior_conflicts() {
    let (e, f, _dir) = setup();
    let mut c = seed(&e);
    c.requested = Settings::new();
    e.store
        .record_state_only(
            &c,
            &settings(json!({"secret":crate::redact::REDACTED,"vlan":20})),
        )
        .unwrap();
    let sent = "invented-expected-value";
    let current = "invented-later-value";
    let id = e
        .store
        .record_state_only(&c, &settings(json!({"secret":sent,"vlan":30})))
        .unwrap();
    e.store
        .record_state_only(&c, &settings(json!({"secret":current,"vlan":30})))
        .unwrap();
    let err = undo(&e, id, ChangeOptions::default()).await.unwrap_err();
    assert_eq!(err.details(), json!({"fields":["secret"]}));
    assert_eq!(writes(&f), 0);
    let r = undo(
        &e,
        id,
        ChangeOptions {
            overwrite: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(r.warnings.iter().any(|w| w.contains("secret")));
    assert_eq!(
        e.store
            .expected(&e.scope, Kind::Networks, "a")
            .unwrap()
            .unwrap()
            .settings
            .unwrap(),
        settings(json!({"secret":current,"vlan":20}))
    );
    assert!(!json!(&r).to_string().contains(current));
}

#[tokio::test]
async fn undo_create_without_readback_conflicts_on_writable_extras() {
    let (e, f, _dir) = setup();
    f.offline_after_write();
    let mut create = intent(json!({"name":"Created"}));
    create.action = Action::Create;
    create.target = None;
    let result = e
        .change(create, &ChangeOptions::default(), origin())
        .await
        .unwrap();
    f.go_online();
    let created = row(&e);
    assert!(result.resource.is_none());
    assert_eq!(json!(result)["resource_id"], json!(created.new.vendor_id));
    assert!(created.finish.after.is_none());
    let id = created.new.vendor_id.unwrap();
    f.replace_settings(
        &id,
        settings(json!({"name":"Created","vlan":30,"id":id,"stat_rx":1})),
    );
    assert!(
        matches!(undo(&e,1,ChangeOptions::default()).await,Err(Error::Conflict{fields}) if fields==["vlan"])
    );
    assert_eq!(writes(&f), 1);
    let result = undo(
        &e,
        1,
        ChangeOptions {
            overwrite: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        result
            .warnings
            .iter()
            .any(|w| w.contains("Read-back unavailable"))
    );
    assert_eq!(writes(&f), 2);
}

#[tokio::test]
async fn undo_late_create_warns_without_claiming_readback_missing() {
    let (e, f, _dir) = setup();
    let mut c = seed(&e);
    c.action = Action::Create;
    c.before = None;
    c.vendor_id = Some("a".into());
    c.requested = settings(json!({"vlan":20}));
    let id = e.store.insert_pending(&c).unwrap();
    e.settle().await.unwrap();
    assert!(row(&e).finish.after.is_some());
    assert_eq!(row(&e).settled_late, Some(true));
    let r = undo(&e, id, ChangeOptions::default()).await.unwrap();
    assert!(
        r.warnings
            .iter()
            .any(|w| w.to_lowercase().contains("side effects"))
    );
    assert!(
        !r.warnings
            .iter()
            .any(|w| w.contains("Read-back unavailable"))
    );
    assert_eq!(writes(&f), 1);
}

#[tokio::test]
async fn undo_late_delete_warns_about_unknown_side_effects() {
    let (e, f, _dir) = setup();
    let mut c = seed(&e);
    c.action = Action::Delete;
    c.requested = Settings::new();
    f.delete(&resource()).await.unwrap();
    let id = e.store.insert_pending(&c).unwrap();
    e.settle().await.unwrap();
    assert_eq!(row(&e).settled_late, Some(true));
    let r = undo(&e, id, ChangeOptions::default()).await.unwrap();
    assert!(
        r.warnings
            .iter()
            .any(|w| w.to_lowercase().contains("side effects"))
    );
    assert!(r.warnings.iter().any(|w| w.contains("references")));
    assert_eq!(writes(&f), 2);
}

#[tokio::test]
async fn undo_originally_forced_change_still_requires_force() {
    let (e, f, _dir) = setup();
    f.set_guard(GuardFinding::Risky(vec!["test path".into()]));
    e.change(
        intent(json!({"vlan":30})),
        &ChangeOptions {
            force: true,
            ..Default::default()
        },
        origin(),
    )
    .await
    .unwrap();
    assert!(row(&e).new.forced);
    assert!(matches!(
        undo(&e, 1, ChangeOptions::default()).await,
        Err(Error::Refused { .. })
    ));
    assert_eq!(writes(&f), 1);
    undo(
        &e,
        1,
        ChangeOptions {
            force: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(e.store.change(2).unwrap().unwrap().new.forced);
    assert_eq!(f.last_write_patch(), settings(json!({"vlan":20})));
}

#[tokio::test]
async fn lost_create_does_not_claim_different_settings() {
    let (e, f, _dir) = setup();
    let mut c = seed(&e);
    c.action = Action::Create;
    c.vendor_id = None;
    c.before = None;
    c.name = "Beta".into();
    c.requested = settings(json!({"name":"Beta","vlan":30}));
    let id = e.store.insert_pending(&c).unwrap();
    f.create(Kind::Networks, &settings(json!({"name":"Beta","vlan":40})))
        .await
        .unwrap();
    assert_eq!(e.settle().await.unwrap().settled, Vec::<String>::new());
    assert_eq!(
        e.store.change(id).unwrap().unwrap().finish.outcome,
        Outcome::Unknown
    );
}

#[tokio::test]
async fn lost_create_cannot_claim_later_create() {
    let (e, f, _dir) = setup();
    let mut old = seed(&e);
    old.action = Action::Create;
    old.before = None;
    old.vendor_id = None;
    old.name = "Beta".into();
    old.requested = settings(json!({"name":"Beta"}));
    let first = e.store.insert_pending(&old).unwrap();
    let mut i = intent(json!({"name":"Beta"}));
    i.action = Action::Create;
    i.target = None;
    e.change(
        i,
        &ChangeOptions {
            force: true,
            ..Default::default()
        },
        origin(),
    )
    .await
    .unwrap();
    assert_eq!(e.settle().await.unwrap().settled, Vec::<String>::new());
    assert_eq!(
        e.store.change(first).unwrap().unwrap().finish.outcome,
        Outcome::Unknown
    );
    assert_eq!(writes(&f), 1);
}

#[tokio::test]
async fn lost_create_cannot_claim_id_recorded_by_an_earlier_create() {
    let (e, f, _dir) = setup();
    let mut i = intent(json!({"name":"Beta"}));
    i.action = Action::Create;
    i.target = None;
    e.change(i, &ChangeOptions::default(), origin())
        .await
        .unwrap();
    let mut lost = seed(&e);
    lost.action = Action::Create;
    lost.before = None;
    lost.vendor_id = None;
    lost.name = "Beta".into();
    lost.requested = settings(json!({"name":"Beta"}));
    let id = e.store.insert_pending(&lost).unwrap();
    assert_eq!(e.settle().await.unwrap().settled, Vec::<String>::new());
    assert_eq!(
        e.store.change(id).unwrap().unwrap().finish.outcome,
        Outcome::Unknown
    );
    assert_eq!(writes(&f), 1);
}

#[tokio::test]
async fn lost_create_matches_when_secret_is_unavailable() {
    let (e, f, _dir) = setup();
    let mut c = seed(&e);
    c.action = Action::Create;
    c.vendor_id = None;
    c.before = None;
    c.name = "Beta".into();
    let invented = ["invented", "value"].join("-");
    c.requested = settings(json!({"name":"Beta","vlan":30,"x_pass":invented}));
    let id = e.store.insert_pending(&c).unwrap();
    f.create(Kind::Networks, &settings(json!({"name":"Beta","vlan":30})))
        .await
        .unwrap();
    assert_eq!(e.settle().await.unwrap().settled, ["chg_0001"]);
    let change = e.store.change(id).unwrap().unwrap();
    assert_eq!(change.finish.outcome, Outcome::Succeeded);
    assert!(change.matched_by_name);
}

#[test]
fn netman_error_context_is_scrubbed_and_controller_text_is_withheld() {
    let known = ["invented", "known"].join("-");
    let hidden = ["invented", "unknown"].join("-");
    let mut error = VendorError::netman(Delivery::Rejected, format!("API key was refused {known}"));
    error.append_controller_text(&hidden);
    let result = crate::pipeline::sanitized_error(error, std::slice::from_ref(&known), &[], true);
    assert!(result.to_string().contains("API key was refused"));
    assert!(result.to_string().contains("controller message withheld"));
    assert!(!result.to_string().contains(&known));
    assert!(!result.to_string().contains(&hidden));
    let error = VendorError::new(Delivery::Rejected, format!("arbitrary {hidden}"));
    let result = crate::pipeline::sanitized_error(error, &[], &[], true);
    assert_eq!(result.to_string(), "controller message withheld");
}

#[tokio::test]
async fn cancelled_sending_worker_reports_unknown() {
    let (e, f, _dir) = setup();
    let (entered, _release) = f.pause_next_write();
    let worker = e.clone();
    let task = tokio::spawn(async move { change(&worker, json!({"vlan":30})).await });
    entered.notified().await;
    e.drain.stop_accepting();
    e.drain.abort_tasks();
    assert!(
        matches!(task.await.unwrap(), Err(Error::OutcomeUnknown { change_id, .. }) if change_id == "chg_0001")
    );
}

#[tokio::test]
async fn undo_delete_refuses_different_controller_address() {
    let (e, f, _dir) = setup();
    let e = e.with_address("https://first.invalid".into());
    let mut deletion = intent(json!({}));
    deletion.action = Action::Delete;
    e.change(deletion, &ChangeOptions::default(), origin())
        .await
        .unwrap();
    let replacement = e.clone().with_address("https://second.invalid".into());
    let before = f.calls.lock().unwrap().len();
    let error = undo(&replacement, 1, ChangeOptions::default())
        .await
        .unwrap_err();
    assert_eq!(error.exit_code(), 4);
    assert!(error.to_string().contains("https://first.invalid"));
    assert!(error.to_string().contains("https://second.invalid"));
    assert_eq!(f.calls.lock().unwrap().len(), before);
}

#[tokio::test]
async fn other_address_pending_and_expected_state_are_isolated() {
    let (e, f, _dir) = setup();
    let first = e.with_address("https://first.invalid".into());
    change(&first, json!({"vlan":30})).await.unwrap();
    let mut pending = seed(&first);
    pending.address = first.address.clone();
    let id = first.store.insert_pending(&pending).unwrap();
    let replacement = first.clone().with_address("https://second.invalid".into());
    let count = f.calls.lock().unwrap().len();
    assert_eq!(
        replacement.settle().await.unwrap().settled,
        [] as [String; 0]
    );
    assert_eq!(count, f.calls.lock().unwrap().len());
    assert_eq!(
        first.store.change(id).unwrap().unwrap().finish.outcome,
        Outcome::Pending
    );
    assert!(
        replacement
            .store
            .expected_at(
                &replacement.scope,
                replacement.address.as_deref(),
                Kind::Networks,
                "a"
            )
            .unwrap()
            .is_none()
    );
    change(&replacement, json!({"vlan":40})).await.unwrap();
    assert_eq!(
        first.store.change(id).unwrap().unwrap().finish.outcome,
        Outcome::Pending
    );
    assert_eq!(
        first
            .store
            .expected_at(&first.scope, first.address.as_deref(), Kind::Networks, "a")
            .unwrap()
            .unwrap()
            .settings
            .unwrap()["vlan"],
        30
    );
}

#[tokio::test]
async fn fresh_engine_history_leaves_live_create_pending() {
    let (e, f, _dir) = setup();
    let other =
        Engine::new(e.scope.clone(), f.clone(), e.store.clone()).with_settle_delay(Duration::ZERO);
    let (entered, release) = f.pause_next_write();
    let worker = e.clone();
    let task = tokio::spawn(async move {
        let mut i = intent(json!({"name":"Beta"}));
        i.action = Action::Create;
        i.target = None;
        worker.change(i, &ChangeOptions::default(), origin()).await
    });
    entered.notified().await;
    let _ = other.change_list().await.unwrap();
    let pending = row(&e).finish.outcome;
    release.notify_one();
    let result = task.await.unwrap().unwrap();
    assert_eq!(pending, Outcome::Pending);
    assert_eq!(result.status, Status::Changed);
    let record = row(&e);
    assert_eq!(record.finish.outcome, Outcome::Succeeded);
    assert_eq!(record.new.vendor_id, result.resource_id);
    assert_eq!(record.finish.after.unwrap().name, "Beta");
}

#[tokio::test]
async fn late_settle_cannot_replace_newer_write() {
    for create in [false, true] {
        let (e, f, _dir) = setup();
        let mut old = seed(&e);
        if create {
            old.action = Action::Create;
            old.vendor_id = None;
            old.before = None;
            old.requested.insert("name".into(), json!("Alpha"));
        }
        e.store.insert_pending(&old).unwrap();
        f.replace_settings("a", settings(json!({"name":"Alpha","vlan":30})));
        let (entered, release) = f.pause_next_get();
        let worker = e.clone();
        let task = tokio::spawn(async move { worker.settle().await.unwrap() });
        entered.notified().await;
        let other = Engine::new(
            e.scope.clone(),
            Arc::new(FakeAdapter::new(vec![resource()])),
            e.store.clone(),
        );
        other
            .change(
                intent(json!({"vlan":40,"name":"Renamed"})),
                &ChangeOptions {
                    force: true,
                    ..Default::default()
                },
                origin(),
            )
            .await
            .unwrap();
        let newer = e.store.change(2).unwrap().unwrap();
        release.notify_one();
        let result = task.await.unwrap();
        assert_eq!(result.settled, Vec::<String>::new());
        assert_eq!(result.warnings, ["Earlier change chg_0001 remains unknown"]);
        assert_eq!(row(&e).finish.outcome, Outcome::Unknown);
        assert_eq!(
            serde_json::to_value(e.store.change(2).unwrap().unwrap()).unwrap(),
            serde_json::to_value(newer).unwrap()
        );
        let expected = e
            .store
            .expected_at(&e.scope, None, Kind::Networks, "a")
            .unwrap()
            .unwrap()
            .settings
            .unwrap();
        assert_eq!(expected["vlan"], 40);
        assert_eq!(expected["name"], "Renamed");
    }
}

#[tokio::test]
async fn older_create_cannot_claim_while_newer_is_live() {
    let (e, f, _dir) = setup();
    let e = e.with_settle_delay(Duration::ZERO);
    let mut c = seed(&e);
    c.action = Action::Create;
    c.before = None;
    c.vendor_id = None;
    c.name = "Beta".into();
    c.requested = settings(json!({"name":"Beta"}));
    let older = e.store.insert_pending(&c).unwrap();
    let writer = e.store.insert_live_pending(&c).unwrap();
    f.create(Kind::Networks, &c.requested).await.unwrap();
    assert_eq!(e.settle().await.unwrap().settled, Vec::<String>::new());
    assert_eq!(
        e.store.change(older).unwrap().unwrap().finish.outcome,
        Outcome::Unknown
    );
    e.store
        .finish(
            2,
            &crate::store::Finish {
                outcome: Outcome::Unknown,
                after: None,
                side_effects: vec![],
                side_effects_unknown: None,
                error: None,
            },
        )
        .unwrap();
    drop(writer);
    assert_eq!(e.settle().await.unwrap().settled, Vec::<String>::new());
    assert!(e.store.change(2).unwrap().unwrap().new.vendor_id.is_none());
    assert!(undo(&e, older, ChangeOptions::default()).await.is_err());
}

#[tokio::test]
async fn newer_unbound_create_inserted_during_read_prevents_claim() {
    let (e, f, _dir) = setup();
    let e = e.with_settle_delay(Duration::ZERO);
    let mut c = seed(&e);
    c.action = Action::Create;
    c.before = None;
    c.vendor_id = None;
    c.name = "Beta".into();
    c.requested = settings(json!({"name":"Beta"}));
    e.store.insert_pending(&c).unwrap();
    f.create(Kind::Networks, &c.requested).await.unwrap();
    let (entered, release) = f.pause_next_get();
    let worker = e.clone();
    let task = tokio::spawn(async move { worker.settle().await.unwrap() });
    entered.notified().await;
    let newer = e.store.insert_pending(&c).unwrap();
    release.notify_one();
    assert_eq!(task.await.unwrap().settled, Vec::<String>::new());
    assert_eq!(row(&e).finish.outcome, Outcome::Unknown);
    assert_eq!(e.settle().await.unwrap().settled, Vec::<String>::new());
    assert!(
        e.store
            .change(newer)
            .unwrap()
            .unwrap()
            .new
            .vendor_id
            .is_none()
    );
    assert!(undo(&e, 1, ChangeOptions::default()).await.is_err());
}

#[tokio::test]
async fn echoed_secrets_in_create_and_history_and_resources() {
    let (e, _f, _dir) = setup();
    let long = ["invented", "secret"].join("-");
    let short = ["p", "in"].concat();
    let mut i = intent(json!({"name":long,"secret":long,"x_short":short,
        "note":format!("{long} {short} pinwheel")}));
    i.action = Action::Create;
    i.target = None;
    let result = e
        .change(i, &ChangeOptions::default(), origin())
        .await
        .unwrap();
    assert_eq!(result.resource.as_ref().unwrap()["name"], "[redacted]");
    let expected = json!("[redacted] [redacted] pinwheel");
    assert_eq!(
        result.resource.as_ref().unwrap()["settings"]["note"],
        expected
    );
    assert_eq!(
        result
            .changes
            .iter()
            .find(|c| c.path == "note")
            .unwrap()
            .after
            .as_ref(),
        Some(&expected)
    );
    let stored = row(&e);
    assert_eq!(
        stored.new.requested["note"],
        format!("{long} {short} pinwheel")
    );
    assert_eq!(stored.new.inputs["note"], expected);
    assert_eq!(stored.new.name, long);
    assert_eq!(stored.finish.after.unwrap().name, long);
    let target = e
        .adapter
        .list(Kind::Networks)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.name == long)
        .unwrap();
    let mut dry = intent(json!({"vlan":30}));
    dry.target = Some(target);
    let preview = e
        .change(
            dry,
            &ChangeOptions {
                dry_run: true,
                ..Default::default()
            },
            origin(),
        )
        .await
        .unwrap();
    assert_eq!(preview.resource.unwrap()["name"], "[redacted]");
    for (tool, inputs, pointer) in [
        (
            "changes_show",
            json!({"target":"chg_0001"}),
            "/new/requested/note",
        ),
        ("changes_list", json!({}), "/items/0/new/requested/note"),
        ("networks_show", json!({"target":long}), "/settings/note"),
        ("networks_list", json!({}), "/items/1/settings/note"),
    ] {
        let output = e
            .execute(
                crate::catalog::find(tool).unwrap(),
                Request {
                    inputs: settings(inputs),
                    options: ChangeOptions::default(),
                    origin: origin(),
                },
            )
            .await
            .unwrap();
        if tool == "networks_list" {
            let beta = output["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["name"] == "[redacted]")
                .unwrap();
            assert_eq!(beta["settings"]["note"], expected);
        } else {
            assert_eq!(output.pointer(pointer), Some(&expected), "{tool}");
            let record = match tool {
                "changes_show" => &output,
                "changes_list" => &output["items"][0],
                _ => {
                    assert_eq!(output["name"], "[redacted]");
                    continue;
                }
            };
            assert_eq!(record["new"]["name"], "[redacted]");
            assert_eq!(record["finish"]["after"]["name"], "[redacted]");
        }
    }
}

#[tokio::test]
async fn acknowledged_pending_create_prevents_old_reader_claim() {
    let (e, f, _dir) = setup();
    let e = e.with_settle_delay(Duration::ZERO);
    let mut c = seed(&e);
    c.action = Action::Create;
    c.before = None;
    c.vendor_id = None;
    c.name = "Beta".into();
    c.requested = settings(json!({"name":"Beta"}));
    let old = e.store.insert_pending(&c).unwrap();
    let vendor_id = f.create(Kind::Networks, &c.requested).await.unwrap();
    let (entered, release) = f.pause_next_get();
    let worker = e.clone();
    let task = tokio::spawn(async move { worker.settle().await.unwrap() });
    entered.notified().await;
    let writer = e.store.insert_live_pending(&c).unwrap();
    e.store.record_created_id(writer.id, &vendor_id).unwrap();
    release.notify_one();
    assert_eq!(task.await.unwrap().settled, Vec::<String>::new());
    let old = e.store.change(old).unwrap().unwrap();
    assert_eq!(old.finish.outcome, Outcome::Unknown);
    assert!(old.new.vendor_id.is_none());
    let newer = e.store.change(writer.id).unwrap().unwrap();
    assert_eq!(newer.finish.outcome, Outcome::Pending);
    assert_eq!(newer.new.vendor_id, Some(vendor_id));
}

#[tokio::test]
async fn unknown_delivery_cannot_claim_network_with_other_unbound_create() {
    let (e, f, _dir) = setup();
    let mut c = seed(&e);
    c.action = Action::Create;
    c.before = None;
    c.vendor_id = None;
    c.name = "Beta".into();
    c.requested = settings(json!({"name":"Beta"}));
    let old = e.store.insert_pending(&c).unwrap();
    f.apply_then_fail(failure(Delivery::Unknown));
    let mut i = intent(json!({"name":"Beta"}));
    i.action = Action::Create;
    i.target = None;
    assert!(matches!(
        e.change(
            i,
            &ChangeOptions {
                force: true,
                ..Default::default()
            },
            origin()
        )
        .await,
        Err(Error::OutcomeUnknown { .. })
    ));
    for id in [old, old + 1] {
        let record = e.store.change(id).unwrap().unwrap();
        assert_eq!(record.finish.outcome, Outcome::Unknown);
        assert!(record.new.vendor_id.is_none());
        assert!(undo(&e, id, ChangeOptions::default()).await.is_err());
    }
}

#[tokio::test]
async fn absent_network_can_settle_despite_other_unbound_create() {
    let (e, _f, _dir) = setup();
    let e = e.with_settle_delay(Duration::ZERO);
    let mut c = seed(&e);
    c.action = Action::Create;
    c.before = None;
    c.vendor_id = None;
    c.name = "Beta".into();
    c.requested = settings(json!({"name":"Beta"}));
    let first = e.store.insert_pending(&c).unwrap();
    let second = e.store.insert_pending(&c).unwrap();
    assert_eq!(e.settle().await.unwrap().settled.len(), 2);
    for id in [first, second] {
        assert_eq!(
            e.store.change(id).unwrap().unwrap().finish.outcome,
            Outcome::Failed
        );
    }
}

#[tokio::test]
async fn one_unbound_create_can_settle_after_other_fails() {
    let (e, f, _dir) = setup();
    let e = e.with_settle_delay(Duration::ZERO);
    let mut c = seed(&e);
    c.action = Action::Create;
    c.before = None;
    c.vendor_id = None;
    c.name = "Beta".into();
    c.requested = settings(json!({"name":"Beta"}));
    let first = e.store.insert_pending(&c).unwrap();
    let vendor_id = f.create(Kind::Networks, &c.requested).await.unwrap();
    c.existing_ids.push(vendor_id.clone());
    let second = e.store.insert_pending(&c).unwrap();
    assert_eq!(e.settle().await.unwrap().settled, ["chg_0002"]);
    assert_eq!(e.settle().await.unwrap().settled, ["chg_0001"]);
    assert_eq!(
        e.store.change(second).unwrap().unwrap().finish.outcome,
        Outcome::Failed
    );
    let record = e.store.change(first).unwrap().unwrap();
    assert_eq!(record.finish.outcome, Outcome::Succeeded);
    assert_eq!(record.new.vendor_id, Some(vendor_id));
}

#[tokio::test]
async fn change_history_scrubs_both_resource_names() {
    let (e, f, _dir) = setup();
    let invented = ["invented", "secret"].join("-");
    let requested = settings(json!({"name": invented, "secret": invented}));
    let id = f.create(Kind::Networks, &requested).await.unwrap();
    let mut i = intent(json!({"vlan":30}));
    i.target = f.get(Kind::Networks, &id).await.unwrap();
    let result = e
        .change(i, &ChangeOptions::default(), origin())
        .await
        .unwrap();
    assert_eq!(result.resource.unwrap()["name"], "[redacted]");
    let output = e
        .execute(
            crate::catalog::find("changes_show").unwrap(),
            Request {
                inputs: settings(json!({"target":"chg_0001"})),
                options: ChangeOptions::default(),
                origin: origin(),
            },
        )
        .await
        .unwrap();
    assert_eq!(output["new"]["name"], "[redacted]");
    assert_eq!(output["new"]["before"]["name"], "[redacted]");
    assert_eq!(output["finish"]["after"]["name"], "[redacted]");
    let record = row(&e);
    assert_eq!(record.new.before.unwrap().name, invented);
    assert_eq!(record.finish.after.unwrap().name, invented);
}
