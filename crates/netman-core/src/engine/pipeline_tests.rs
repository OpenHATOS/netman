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
    VendorError {
        delivery,
        message: "invented failure".into(),
    }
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
    assert_eq!(e.settle().await.unwrap(), Vec::<String>::new());
    let e = e.with_settle_delay(Duration::ZERO);
    assert_eq!(e.settle().await.unwrap(), ["chg_0001"]);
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
        e.with_settle_delay(Duration::ZERO).settle().await.unwrap(),
        Vec::<String>::new()
    );
    assert_eq!(writes(&f), 0);
}
#[tokio::test]
async fn pending_from_an_earlier_run_is_settled_at_start() {
    let (e, f, _dir) = setup();
    let mut c = seed(&e);
    c.requested = settings(json!({"vlan":20}));
    e.store.insert_pending(&c).unwrap();
    assert_eq!(e.settle().await.unwrap(), ["chg_0001"]);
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
    let _lock = e.change_lock.lock().await;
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
    assert_eq!(writes(&f), 1);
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
    assert!(row(&e).finish.after.is_none());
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
    assert_eq!(e.settle().await.unwrap(), ["chg_0001"]);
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
            f.upgrade().unwrap().fail_next(VendorError {
                delivery: Delivery::Rejected,
                message: format!("rejected {secret}"),
            });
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
        e.with_settle_delay(Duration::ZERO).settle().await.unwrap(),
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
    assert_eq!(e.settle().await.unwrap(), Vec::<String>::new());
    assert_eq!(
        e.with_settle_delay(Duration::ZERO).settle().await.unwrap(),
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
    assert_eq!(e.settle().await.unwrap(), ["chg_0001"]);
    assert_eq!(row(&e).finish.outcome, Outcome::Succeeded);
    assert_eq!(writes(&f), 1);
}
