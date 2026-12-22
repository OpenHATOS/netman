use super::{CONFIG, Fixture, live, mount_info};
use netman_core::{
    error::Result,
    protocol::{Admin, WireResponse},
};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::task::JoinHandle;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path, path_regex},
};
type Records = Arc<std::sync::Mutex<Vec<Value>>>;

// Stateful HTTP console: exercises the real UniFi adapter, guard, service,
// socket protocol, change history and undo, with invented network records.
async fn live_console(side_effect: bool) -> (Fixture, MockServer, Records, JoinHandle<Result<()>>) {
    let mock = MockServer::start().await;
    let records = Arc::new(std::sync::Mutex::new(vec![
        json!({"_id":"management","external_id":"management-external","name":"Mock management","purpose":"corporate","vlan":3900,"ip_subnet":"127.0.0.1/24","dhcpd_enabled":false}),
        json!({"_id":"overlap","external_id":"overlap-external","name":"Mock overlap","purpose":"corporate","vlan":10,"ip_subnet":"10.213.0.1/23"}),
    ]));
    mount_networks(&mock, &records, side_effect).await;
    mount_auxiliary(&mock, &records).await;
    mount_info(&mock, "11.1.61", "default").await;
    let mut f = Fixture::new();
    f.options.poll = Duration::from_millis(500);
    let task = f.start();
    assert!(matches!(
        f.admin(Admin::ConfigSet {
            text: CONFIG.replace("http://127.0.0.1:9", &mock.uri())
        })
        .await,
        WireResponse::Ok(_)
    ));
    (f, mock, records, task)
}

async fn mount_networks(mock: &MockServer, records: &Records, side_effect: bool) {
    let legacy = "/proxy/network/api/s/default/rest/networkconf";
    let state = records.clone();
    Mock::given(method("GET"))
        .and(path(legacy))
        .respond_with(move |_: &wiremock::Request| {
            ResponseTemplate::new(200)
                .set_body_json(json!({"meta":{"rc":"ok"},"data":*state.lock().unwrap()}))
        })
        .mount(mock)
        .await;
    let state = records.clone();
    let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path(legacy))
        .respond_with(move |request: &wiremock::Request| {
            let mut resource: Value = request.body_json().unwrap();
            let n = counter.fetch_add(1, Ordering::SeqCst);
            resource["_id"] = json!(format!("internal-{n}"));
            resource["external_id"] = json!(format!("external-{n}"));
            state.lock().unwrap().push(resource.clone());
            ResponseTemplate::new(200).set_body_json(json!({"meta":{"rc":"ok"},"data":[resource]}))
        })
        .mount(mock)
        .await;
    let state = records.clone();
    Mock::given(method("PUT"))
        .and(path_regex(format!("{legacy}/.*")))
        .respond_with(move |request: &wiremock::Request| {
            let id = request.url.path_segments().unwrap().next_back().unwrap();
            let mut state = state.lock().unwrap();
            let resource = state.iter_mut().find(|r| r["_id"] == id).unwrap();
            let patch: Value = request.body_json().unwrap();
            resource
                .as_object_mut()
                .unwrap()
                .extend(patch.as_object().unwrap().clone());
            if side_effect && patch.get("vlan").is_some() {
                resource.as_object_mut().unwrap().remove("domain_name");
            }
            ResponseTemplate::new(200).set_body_json(json!({"meta":{"rc":"ok"},"data":[resource]}))
        })
        .mount(mock)
        .await;
    let state = records.clone();
    Mock::given(method("GET"))
        .and(path_regex(
            "/proxy/network/integration/v1/sites/site-1/networks/.*",
        ))
        .respond_with(move |request: &wiremock::Request| {
            let id = request.url.path_segments().unwrap().next_back().unwrap();
            let state = state.lock().unwrap();
            match state.iter().find(|r| r["external_id"] == id) {
                Some(resource) => ResponseTemplate::new(200)
                    .set_body_json(json!({"id":id,"name":resource["name"]})),
                None => ResponseTemplate::new(404),
            }
        })
        .mount(mock)
        .await;
    let state = records.clone();
    Mock::given(method("DELETE"))
        .and(path_regex(
            "/proxy/network/integration/v1/sites/site-1/networks/.*",
        ))
        .respond_with(move |request: &wiremock::Request| {
            let id = request.url.path_segments().unwrap().next_back().unwrap();
            state.lock().unwrap().retain(|r| r["external_id"] != id);
            ResponseTemplate::new(204)
        })
        .mount(mock)
        .await;
}

async fn mount_auxiliary(mock: &MockServer, records: &Records) {
    for (endpoint, data) in [
        (
            "stat/sta",
            json!([{"ip":"127.0.0.1","mac":"02:00:00:00:00:01","network_id":"management","sw_mac":"02:00:00:00:00:02"}]),
        ),
        (
            "stat/device",
            json!([{"ip":"127.0.0.1","mac":"02:00:00:00:00:02","type":"udm"}]),
        ),
        (
            "rest/wlanconf",
            json!([{"_id":"wifi-1","name":"Mock WiFi"}]),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/proxy/network/api/s/default/{endpoint}")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"meta":{"rc":"ok"},"data":data})),
            )
            .mount(mock)
            .await;
    }
    for endpoint in ["firewall/zones", "firewall/policies"] {
        let state = records.clone();
        Mock::given(method("GET"))
            .and(path(format!(
                "/proxy/network/integration/v1/sites/site-1/{endpoint}"
            )))
            .respond_with(move |_: &wiremock::Request| {
                let mut data = vec![json!({"id":"mock-1","name":"Mock resource"})];
                if endpoint == "firewall/policies"
                    && state
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|n| n["name"].as_str().unwrap().starts_with("netman-test-"))
                {
                    data.push(json!({"id":"automatic-1","name":"Mock automatic policy"}));
                }
                ResponseTemplate::new(200)
                    .set_body_json(json!({"totalCount":data.len(),"data":data}))
            })
            .mount(mock)
            .await;
    }
}

#[tokio::test]
async fn live_sequence_mock_http_console() {
    let (f, mock, records, _task) = live_console(false).await;
    let before = records.lock().unwrap().clone();
    let socket = f.socket();
    tokio::task::spawn_blocking(move || live::run_socket(&socket))
        .await
        .unwrap();
    assert_eq!(*records.lock().unwrap(), before);
    let requests = mock.received_requests().await.unwrap();
    let creates: Vec<_> = requests
        .iter()
        .filter(|r| r.method.as_str() == "POST")
        .collect();
    assert_eq!(creates.len(), 2);
    let initial: serde_json::Value = creates[0].body_json().unwrap();
    assert_eq!(initial["vlan"], 3901);
    assert_eq!(initial["ip_subnet"], "10.213.2.1/24");
    assert_eq!(initial["dhcpd_enabled"], false);
}

#[tokio::test]
async fn live_sequence_reports_vlan_side_effect_and_cleans_up() {
    let (f, _mock, records, _task) = live_console(true).await;
    let before = records.lock().unwrap().clone();
    let socket = f.socket();
    let error = tokio::task::spawn_blocking(move || live::run_socket(&socket))
        .await
        .unwrap_err()
        .into_panic();
    assert!(
        error
            .downcast_ref::<String>()
            .unwrap()
            .contains("VLAN update side effects: [\"domain_name\"]")
    );
    assert_eq!(*records.lock().unwrap(), before);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LiveFault {
    Assertion,
    Interrupt,
    WrongLiveName,
    ExistingTest,
    DeleteIdPresent,
    DeleteNamePresent,
    DeleteRecordAction,
    DeleteRecordOutcome,
    DeleteRecordActor,
    DeleteRecordId,
    DeleteRecordVendorId,
    DeleteRecordName,
    DeleteRecordOtherTestName,
    DeleteRecordRead,
    DeleteListRead,
    UndoUnknown,
    UndoMissingId,
    UndoWrongReadName,
    UndoAmbiguousRecovery,
    UndoExistingIdRecovery,
    UndoNoMatchRecovery,
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Keep the fault table and its socket-boundary assertions together.
async fn live_sequence_mock_failures() {
    for fault in [
        LiveFault::Assertion,
        LiveFault::Interrupt,
        LiveFault::WrongLiveName,
        LiveFault::ExistingTest,
        LiveFault::DeleteIdPresent,
        LiveFault::DeleteNamePresent,
        LiveFault::DeleteRecordAction,
        LiveFault::DeleteRecordOutcome,
        LiveFault::DeleteRecordActor,
        LiveFault::DeleteRecordId,
        LiveFault::DeleteRecordVendorId,
        LiveFault::DeleteRecordName,
        LiveFault::DeleteRecordOtherTestName,
        LiveFault::DeleteRecordRead,
        LiveFault::DeleteListRead,
        LiveFault::UndoUnknown,
        LiveFault::UndoMissingId,
        LiveFault::UndoWrongReadName,
        LiveFault::UndoAmbiguousRecovery,
        LiveFault::UndoExistingIdRecovery,
        LiveFault::UndoNoMatchRecovery,
    ] {
        let (f, mock, records, _task) = live_console(false).await;
        let before = records.lock().unwrap().clone();
        let socket = f.socket();
        let error = tokio::task::spawn_blocking(move || {
            let interrupted = AtomicBool::new(false);
            let mut test_name = String::new();
            let mut test_id = String::new();
            let mut updates = 0;
            let mut shows = 0;
            let mut undos = 0;
            let mut deleted = false;
            let mut checking_delete = false;
            let mut triggered = false;
            live::run(
                |tool, inputs| {
                    let mut response = live::socket_call(&socket, tool, inputs.clone())?;
                    if tool == "networks_show" {
                        shows += 1;
                    }
                    match tool {
                        "networks_create" => {
                            test_name = inputs["name"].as_str().unwrap().into();
                            test_id = response["resource"]["id"].as_str().unwrap().into();
                        }
                        "networks_update" => {
                            updates += 1;
                            if fault == LiveFault::Interrupt {
                                interrupted.store(true, Ordering::SeqCst);
                            }
                        }
                        "networks_delete" => deleted = true,
                        "undo" => {
                            undos += 1;
                            if undos == 2 {
                                match fault {
                                    LiveFault::UndoUnknown
                                    | LiveFault::UndoAmbiguousRecovery
                                    | LiveFault::UndoExistingIdRecovery
                                    | LiveFault::UndoNoMatchRecovery => {
                                        return Err("outcome_unknown".into());
                                    }
                                    LiveFault::UndoMissingId => {
                                        response["resource"]["id"] = serde_json::Value::Null;
                                    }
                                    _ => {}
                                }
                            }
                        }
                        "changes_show" if deleted && undos == 1 => {
                            checking_delete = true;
                            match fault {
                                LiveFault::DeleteRecordAction => {
                                    response["new"]["action"] = json!("update");
                                }
                                LiveFault::DeleteRecordOutcome => {
                                    response["finish"]["outcome"] = json!("unknown");
                                }
                                LiveFault::DeleteRecordActor => {
                                    response["new"]["origin"]["actor"] = json!("other");
                                }
                                LiveFault::DeleteRecordId => {
                                    response["new"]["before"]["id"] = json!("other");
                                }
                                LiveFault::DeleteRecordVendorId => {
                                    response["new"]["vendor_id"] = json!("other");
                                }
                                LiveFault::DeleteRecordOtherTestName => {
                                    response["new"]["before"]["name"] = json!("netman-test-other");
                                }
                                LiveFault::DeleteRecordName => {
                                    response["new"]["before"]["name"] = json!("ordinary");
                                }
                                LiveFault::DeleteRecordRead => return Err("read failed".into()),
                                _ => {}
                            }
                        }
                        "networks_list"
                            if fault == LiveFault::ExistingTest && test_name.is_empty() =>
                        {
                            response["items"]
                                .as_array_mut()
                                .unwrap()
                                .push(json!({"id":"old","name":"netman-test-old","settings":{}}));
                        }
                        "networks_list"
                            if checking_delete
                                && undos == 1
                                && !triggered
                                && matches!(
                                    fault,
                                    LiveFault::DeleteIdPresent
                                        | LiveFault::DeleteNamePresent
                                        | LiveFault::DeleteListRead
                                ) =>
                        {
                            triggered = true;
                            match fault {
                                LiveFault::DeleteIdPresent => response["items"]
                                    .as_array_mut()
                                    .unwrap()
                                    .push(json!({"id":test_id,"name":"ordinary"})),
                                LiveFault::DeleteNamePresent => response["items"]
                                    .as_array_mut()
                                    .unwrap()
                                    .push(json!({"id":"different","name":test_name})),
                                LiveFault::DeleteListRead => return Err("read failed".into()),
                                _ => {}
                            }
                        }
                        "networks_list" if undos == 2 => match fault {
                            LiveFault::UndoAmbiguousRecovery => response["items"]
                                .as_array_mut()
                                .unwrap()
                                .push(json!({"id":"duplicate","name":test_name})),
                            LiveFault::UndoExistingIdRecovery => {
                                let items = response["items"].as_array_mut().unwrap();
                                items.retain(|n| n["name"] != test_name);
                                items[0]["name"] = json!(test_name);
                            }
                            LiveFault::UndoNoMatchRecovery => response["items"]
                                .as_array_mut()
                                .unwrap()
                                .retain(|n| n["name"] != test_name),
                            _ => {}
                        },
                        "networks_show"
                            if !triggered && fault == LiveFault::WrongLiveName && shows == 2 =>
                        {
                            triggered = true;
                            response["name"] = json!("ordinary");
                        }
                        "networks_show"
                            if !triggered && updates == 1 && fault == LiveFault::Assertion =>
                        {
                            triggered = true;
                            response["settings"]["domain_name"] = json!("wrong");
                        }
                        "networks_show"
                            if undos == 2
                                && fault == LiveFault::UndoWrongReadName
                                && !triggered =>
                        {
                            triggered = true;
                            response["name"] = json!("ordinary");
                        }
                        _ => {}
                    }
                    Ok(response)
                },
                &interrupted,
            );
        })
        .await
        .unwrap_err();
        let expected = match fault {
            LiveFault::Assertion => "different fields: domain_name",
            LiveFault::Interrupt => "test interrupted",
            LiveFault::WrongLiveName
            | LiveFault::DeleteRecordName
            | LiveFault::UndoWrongReadName => "name must start with netman-test-",
            LiveFault::ExistingTest => "existing test network: netman-test-old",
            LiveFault::DeleteIdPresent | LiveFault::DeleteNamePresent => {
                "deleted ID or test name still exists"
            }
            LiveFault::DeleteRecordAction => "undo requires delete record",
            LiveFault::DeleteRecordOutcome => "undo requires succeeded change",
            LiveFault::DeleteRecordActor => "wrong change actor",
            LiveFault::DeleteRecordId | LiveFault::DeleteRecordVendorId => "wrong change ID",
            LiveFault::DeleteRecordOtherTestName => "wrong change name",
            LiveFault::DeleteRecordRead => "changes_show failed",
            LiveFault::DeleteListRead => "networks_list failed",
            LiveFault::UndoMissingId => "missing id",
            LiveFault::UndoUnknown
            | LiveFault::UndoAmbiguousRecovery
            | LiveFault::UndoExistingIdRecovery
            | LiveFault::UndoNoMatchRecovery => "undo failed (outcome_unknown)",
        };
        let panic = error.into_panic();
        let message = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&str>().copied())
            .unwrap();
        assert!(message.contains(expected), "{fault:?}: {message}");
        let requests = mock.received_requests().await.unwrap();
        let creates = requests
            .iter()
            .filter(|r| r.method.as_str() == "POST")
            .count();
        if fault == LiveFault::ExistingTest {
            assert_eq!(creates, 0);
        } else if matches!(
            fault,
            LiveFault::UndoUnknown
                | LiveFault::UndoMissingId
                | LiveFault::UndoWrongReadName
                | LiveFault::UndoAmbiguousRecovery
                | LiveFault::UndoExistingIdRecovery
                | LiveFault::UndoNoMatchRecovery
        ) {
            assert_eq!(creates, 2, "{fault:?}");
        } else {
            assert_eq!(creates, 1, "{fault:?}");
        }
        if matches!(
            fault,
            LiveFault::UndoAmbiguousRecovery
                | LiveFault::UndoExistingIdRecovery
                | LiveFault::UndoNoMatchRecovery
        ) {
            let remaining = records.lock().unwrap();
            assert_eq!(remaining.len(), before.len() + 1, "{fault:?}");
            assert_eq!(&remaining[..before.len()], &before, "{fault:?}");
        } else {
            assert_eq!(*records.lock().unwrap(), before, "{fault:?}");
        }
    }
}
