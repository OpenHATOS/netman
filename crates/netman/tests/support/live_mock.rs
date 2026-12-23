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
    live_console_with_detail_errors(side_effect, None).await
}

async fn live_console_with_detail_errors(
    side_effect: bool,
    detail_errors: Option<(u16, usize)>,
) -> (Fixture, MockServer, Records, JoinHandle<Result<()>>) {
    live_console_with_errors(side_effect, detail_errors, 0, 0).await
}

async fn live_console_with_errors(
    side_effect: bool,
    detail_errors: Option<(u16, usize)>,
    list_errors: usize,
    lingering_policy: usize,
) -> (Fixture, MockServer, Records, JoinHandle<Result<()>>) {
    let mock = MockServer::start().await;
    let records = Arc::new(std::sync::Mutex::new(vec![
        json!({"_id":"management","external_id":"management-external","name":"Mock management","purpose":"corporate","vlan":3900,"ip_subnet":"127.0.0.1/24","dhcpd_enabled":false}),
        json!({"_id":"overlap","external_id":"overlap-external","name":"Mock overlap","purpose":"corporate","vlan":10,"ip_subnet":"10.213.0.1/23"}),
    ]));
    mount_networks(&mock, &records, side_effect, detail_errors).await;
    mount_auxiliary(&mock, &records, list_errors, lingering_policy).await;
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

async fn mount_networks(
    mock: &MockServer,
    records: &Records,
    side_effect: bool,
    detail_errors: Option<(u16, usize)>,
) {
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
    let detail_reads = std::sync::Mutex::new(std::collections::HashMap::<String, usize>::new());
    Mock::given(method("GET"))
        .and(path_regex(
            "/proxy/network/integration/v1/sites/site-1/networks/.*",
        ))
        .respond_with(move |request: &wiremock::Request| {
            let id = request.url.path_segments().unwrap().next_back().unwrap();
            let state = state.lock().unwrap();
            if id.starts_with("external-")
                && let Some((status, count)) = detail_errors
            {
                let mut reads = detail_reads.lock().unwrap();
                let read = reads.entry(id.to_owned()).or_default();
                *read += 1;
                if *read <= count {
                    return ResponseTemplate::new(status);
                }
            }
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

async fn mount_auxiliary(
    mock: &MockServer,
    records: &Records,
    list_errors: usize,
    lingering_policy: usize,
) {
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
        let read_counts = std::sync::Mutex::new((String::new(), 0_usize, 0_usize));
        Mock::given(method("GET"))
            .and(path(format!(
                "/proxy/network/integration/v1/sites/site-1/{endpoint}"
            )))
            .respond_with(move |_: &wiremock::Request| {
                let mut data = vec![json!({"id":"mock-1","name":"Mock resource"})];
                let state = state.lock().unwrap();
                let current = state
                    .iter()
                    .find(|n| n["name"].as_str().unwrap().starts_with("netman-test-"));
                let mut reads = read_counts.lock().unwrap();
                if let Some(network) = current {
                    let id = network["external_id"].as_str().unwrap();
                    if reads.0 != id {
                        *reads = (id.to_owned(), 0, 0);
                    }
                    reads.1 += 1;
                    if reads.1 <= list_errors {
                        return ResponseTemplate::new(422);
                    }
                } else if !reads.0.is_empty() {
                    reads.2 += 1;
                }
                if endpoint == "firewall/policies"
                    && (current.is_some() || (!reads.0.is_empty() && reads.2 <= lingering_policy))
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
        let (error, messages, test_name, socket) = tokio::task::spawn_blocking(move || {
            let interrupted = AtomicBool::new(false);
            let mut test_name = String::new();
            let mut test_id = String::new();
            let mut updates = 0;
            let mut shows = 0;
            let mut undos = 0;
            let mut deleted = false;
            let mut checking_delete = false;
            let mut triggered = false;
            let mut messages = Vec::new();
            let error = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                live::run_with(
                    &socket,
                    |tool, inputs, timeout| {
                        let mut response =
                            live::socket_call(&socket, tool, inputs.clone(), timeout)?;
                        if tool == "networks_show" {
                            shows += 1;
                        }
                        match tool {
                            "networks_create" => {
                                test_name = inputs["name"].as_str().unwrap().into();
                                test_id = response["resource_id"].as_str().unwrap().into();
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
                                            response["resource_id"] = serde_json::Value::Null;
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
                                        response["new"]["before"]["name"] =
                                            json!("netman-test-other");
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
                                response["items"].as_array_mut().unwrap().push(
                                    json!({"id":"old","name":"netman-test-old","settings":{}}),
                                );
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
                                if !triggered
                                    && fault == LiveFault::WrongLiveName
                                    && shows == 3 =>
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
                    |_| {},
                    |line| messages.push(line),
                );
            }))
            .unwrap_err();
            (error, messages, test_name, socket)
        })
        .await
        .unwrap();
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
            LiveFault::UndoMissingId => "missing resource_id",
            LiveFault::UndoUnknown
            | LiveFault::UndoAmbiguousRecovery
            | LiveFault::UndoExistingIdRecovery
            | LiveFault::UndoNoMatchRecovery => "undo failed (outcome_unknown)",
        };
        let panic = error;
        let message = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&str>().copied())
            .unwrap();
        assert!(message.contains(expected), "{fault:?}: {message}");
        let fallback = messages.iter().find(|m| m.contains("cleanup failed"));
        if matches!(
            fault,
            LiveFault::UndoAmbiguousRecovery | LiveFault::UndoExistingIdRecovery
        ) {
            let fallback = fallback.expect("recovery must print removal command");
            assert!(fallback.contains(&test_name));
            assert!(fallback.contains(&format!("--socket '{}'", socket.display())));
            assert!(fallback.contains(&format!("networks delete '{test_name}'")));
        } else {
            assert!(fallback.is_none(), "{fault:?}: {messages:?}");
            if fault == LiveFault::UndoNoMatchRecovery {
                assert!(
                    messages
                        .iter()
                        .any(|m| m.contains("no test network was left"))
                );
            }
        }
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CleanupFault {
    CreateLost,
    CreateAbsent,
    CreateMissingId,
    CreateRefused,
    UpdateLost,
    UndoUpdateLost,
    UndoDeleteRefused,
    FirstDeleteUnknown,
    FirstDeleteRefused,
    FinalDeleteUnknown,
    FinalDeleteApplied,
    CleanupDeleteUnknown,
    CleanupDeleteApplied,
    InitialSignal,
    CleanupSignal,
}

struct CleanupResult {
    name: String,
    socket: std::path::PathBuf,
    messages: Vec<String>,
    waits: Vec<Duration>,
    writes: Vec<String>,
    reads: usize,
    remaining: usize,
    http_deletes: usize,
}

#[allow(clippy::too_many_lines)] // Keep the socket-boundary fault injection and observed request counts together.
async fn cleanup_fault(fault: CleanupFault) -> CleanupResult {
    let (f, mock, records, _task) = live_console(false).await;
    let before = records.lock().unwrap().len();
    let socket = f.socket().with_file_name("mock space's.sock");
    std::os::unix::fs::symlink(f.socket(), &socket).unwrap();
    let result = tokio::task::spawn_blocking(move || {
        let interrupted = AtomicBool::new(false);
        let mut name = String::new();
        let mut messages = Vec::new();
        let mut waits = Vec::new();
        let mut writes = Vec::new();
        let mut reads = 0;
        let mut deletes = 0;
        let mut undos = 0;
        let mut wants_cleanup = false;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            live::run_with(
                &socket,
                |tool, inputs, timeout| {
                    if matches!(
                        tool,
                        "networks_create" | "networks_update" | "networks_delete" | "undo"
                    ) {
                        writes.push(tool.to_owned());
                    } else {
                        reads += 1;
                    }
                    if tool == "networks_create" {
                        name = inputs["name"].as_str().unwrap().into();
                        if fault == CleanupFault::CreateAbsent {
                            return Err("socket read failed".into());
                        }
                        if fault == CleanupFault::CreateRefused {
                            return Err("refused".into());
                        }
                    }
                    if tool == "networks_delete" {
                        deletes += 1;
                        if fault == CleanupFault::FirstDeleteRefused && deletes == 1 {
                            return Err("refused".into());
                        }
                        if (fault == CleanupFault::FirstDeleteUnknown && deletes == 1)
                            || (fault == CleanupFault::FinalDeleteUnknown && deletes == 2)
                            || fault == CleanupFault::CleanupDeleteUnknown
                        {
                            return Err("outcome_unknown".into());
                        }
                    }
                    if tool == "undo" {
                        undos += 1;
                        if fault == CleanupFault::UndoDeleteRefused && undos == 2 {
                            return Err("refused".into());
                        }
                    }
                    let mut response = live::socket_call(&socket, tool, inputs, timeout)?;
                    if tool == "networks_list" && reads == 1 && fault == CleanupFault::InitialSignal
                    {
                        interrupted.store(true, Ordering::SeqCst);
                    }
                    if tool == "networks_create" && fault == CleanupFault::CreateMissingId {
                        response["resource_id"] = Value::Null;
                    }
                    if tool == "networks_create" && fault == CleanupFault::CreateLost {
                        return Err("socket read failed".into());
                    }
                    if tool == "networks_update" {
                        if fault == CleanupFault::UpdateLost {
                            return Err("outcome_unknown".into());
                        }
                        if matches!(
                            fault,
                            CleanupFault::CleanupDeleteUnknown
                                | CleanupFault::CleanupDeleteApplied
                                | CleanupFault::CleanupSignal
                        ) && !wants_cleanup
                        {
                            wants_cleanup = true;
                            return Err("refused".into());
                        }
                    }
                    if wants_cleanup
                        && tool == "networks_list"
                        && fault == CleanupFault::CleanupSignal
                    {
                        interrupted.store(true, Ordering::SeqCst);
                    }
                    if tool == "undo" && undos == 1 && fault == CleanupFault::UndoUpdateLost {
                        return Err("socket read failed".into());
                    }
                    if tool == "networks_delete"
                        && ((deletes == 2 && fault == CleanupFault::FinalDeleteApplied)
                            || fault == CleanupFault::CleanupDeleteApplied)
                    {
                        return Err("socket read failed".into());
                    }
                    Ok(response)
                },
                &interrupted,
                |duration| waits.push(duration),
                |line| messages.push(line),
            );
        }));
        assert!(result.is_err(), "fault {fault:?} did not fail the sequence");
        CleanupResult {
            name,
            socket,
            messages,
            waits,
            writes,
            reads,
            remaining: 0,
            http_deletes: 0,
        }
    })
    .await
    .unwrap();
    let mut result = result;
    result.remaining = records.lock().unwrap().len() - before;
    result.http_deletes = mock
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.method.as_str() == "DELETE")
        .count();
    result
}

#[tokio::test]
async fn live_r40_unknown_create_and_update() {
    for fault in [
        CleanupFault::CreateLost,
        CleanupFault::CreateAbsent,
        CleanupFault::CreateMissingId,
        CleanupFault::UpdateLost,
        CleanupFault::UndoUpdateLost,
    ] {
        let result = cleanup_fault(fault).await;
        assert_eq!(result.remaining, 0, "{fault:?}");
        assert_eq!(
            result
                .writes
                .iter()
                .filter(|w| *w == "networks_create")
                .count(),
            1
        );
        let updates = result
            .writes
            .iter()
            .filter(|w| *w == "networks_update")
            .count();
        assert_eq!(
            updates,
            match fault {
                CleanupFault::UpdateLost => 1,
                CleanupFault::UndoUpdateLost => 2,
                _ => 0,
            }
        );
        assert_eq!(
            result.writes.iter().filter(|w| *w == "undo").count(),
            usize::from(fault == CleanupFault::UndoUpdateLost)
        );
        assert_eq!(
            result.http_deletes,
            usize::from(fault != CleanupFault::CreateAbsent),
            "{fault:?}"
        );
        let waited = result.waits.iter().sum::<Duration>();
        if fault == CleanupFault::CreateMissingId {
            assert!(waited.is_zero(), "settled create should not wait");
        } else if fault == CleanupFault::CreateAbsent {
            assert!(
                waited >= Duration::from_secs(20),
                "two absence reads must be separated"
            );
        } else {
            assert!(waited >= Duration::from_secs(15), "{fault:?}");
        }
        assert!(
            !result.messages.iter().any(|m| m.contains("cleanup failed")),
            "{fault:?}"
        );
        if fault == CleanupFault::CreateAbsent {
            assert!(
                result
                    .messages
                    .iter()
                    .any(|m| m.contains("no test network was left"))
            );
        }
    }
}

#[tokio::test]
async fn live_r40_unknown_delete_never_retries() {
    for (fault, deletes, remaining, http) in [
        (CleanupFault::FirstDeleteUnknown, 1, 1, 0),
        (CleanupFault::FinalDeleteUnknown, 2, 1, 1),
        (CleanupFault::FinalDeleteApplied, 2, 0, 2),
        (CleanupFault::CleanupDeleteUnknown, 1, 1, 0),
        (CleanupFault::CleanupDeleteApplied, 1, 0, 1),
    ] {
        let result = cleanup_fault(fault).await;
        assert_eq!(
            result
                .writes
                .iter()
                .filter(|w| *w == "networks_delete")
                .count(),
            deletes,
            "{fault:?}"
        );
        assert_eq!(result.remaining, remaining, "{fault:?}");
        assert_eq!(result.http_deletes, http, "{fault:?}");
        if remaining == 1 {
            assert!(result.waits.iter().sum::<Duration>() >= Duration::from_secs(29));
            assert_eq!(
                result
                    .messages
                    .iter()
                    .filter(|m| m.contains("cleanup failed"))
                    .count(),
                1
            );
            let fallback = result
                .messages
                .iter()
                .find(|m| m.contains("cleanup failed"))
                .expect("fallback");
            assert!(fallback.contains(&result.name));
            let command = fallback.split_once("remove with: ").unwrap().1;
            let args = shell_words::split(command).unwrap();
            assert_eq!(
                &args[..3],
                &["netman", "--socket", result.socket.to_str().unwrap()]
            );
            assert_eq!(&args[3..5], &["networks", "delete"]);
            assert_eq!(
                args[5],
                if fault == CleanupFault::FinalDeleteUnknown {
                    "external-1"
                } else {
                    "external-0"
                }
            );
        } else {
            assert!(!result.messages.iter().any(|m| m.contains("cleanup failed")));
        }
    }
}

#[tokio::test]
async fn live_r40_definite_refusal_has_no_false_fallback() {
    for fault in [
        CleanupFault::CreateRefused,
        CleanupFault::UndoDeleteRefused,
        CleanupFault::FirstDeleteRefused,
    ] {
        let result = cleanup_fault(fault).await;
        assert_eq!(result.remaining, 0);
        assert_eq!(result.waits, [] as [Duration; 0]);
        assert_eq!(
            result.http_deletes,
            usize::from(fault != CleanupFault::CreateRefused)
        );
        assert!(
            !result.messages.iter().any(|m| m.contains("cleanup failed")),
            "{fault:?}"
        );
    }
}

#[tokio::test]
async fn live_r40_signals_before_write_and_during_cleanup() {
    let initial = cleanup_fault(CleanupFault::InitialSignal).await;
    assert_eq!(initial.writes, [] as [String; 0]);
    assert_eq!(
        initial.reads, 1,
        "interrupt must stop initial reads promptly"
    );
    assert_eq!(initial.messages, [] as [String; 0]);
    let cleanup = cleanup_fault(CleanupFault::CleanupSignal).await;
    assert_eq!(cleanup.remaining, 0);
    assert_eq!(cleanup.http_deletes, 1);
    assert!(
        !cleanup
            .messages
            .iter()
            .any(|m| m.contains("cleanup failed"))
    );
}

#[tokio::test]
async fn live_sequence_handles_delayed_official_details() {
    for (status, count, succeeds) in [
        (404, 2, true),
        (500, 2, true),
        (404, 5, true),
        (500, 10, false),
    ] {
        let (f, mock, records, _task) =
            live_console_with_detail_errors(false, Some((status, count))).await;
        let before = records.lock().unwrap().clone();
        let socket = f.socket();
        let result =
            tokio::task::spawn_blocking(move || {
                live::run_with(
                    &socket,
                    |tool, inputs, timeout| {
                        let result = live::socket_call(&socket, tool, inputs, timeout)?;
                        if matches!(tool, "networks_create" | "networks_update" | "undo") {
                            assert!(result["resource_id"].is_string());
                            assert_eq!(result["resource"]["id"], result["resource_id"]);
                            assert!(!result["warnings"].as_array().unwrap().iter().any(
                                |warning| warning.as_str().unwrap().contains("Read-back failed")
                            ));
                        }
                        Ok(result)
                    },
                    &AtomicBool::new(false),
                    |_| {},
                    |_| {},
                );
            })
            .await;
        assert_eq!(result.is_ok(), succeeds, "HTTP {status}, count {count}");
        if let Err(error) = result {
            assert!(
                error
                    .into_panic()
                    .downcast_ref::<String>()
                    .unwrap()
                    .contains("vendor HTTP 500")
            );
        }
        assert_eq!(*records.lock().unwrap(), before);
        let requests = mock.received_requests().await.unwrap();
        assert_eq!(
            requests
                .iter()
                .filter(|r| r.method.as_str() == "POST")
                .count(),
            if succeeds { 2 } else { 1 }
        );
        assert_eq!(
            requests
                .iter()
                .filter(|r| r.method.as_str() == "DELETE")
                .count(),
            if succeeds { 2 } else { 1 }
        );
    }
}

#[tokio::test]
async fn live_rejects_missing_update_readback_and_cleans_up() {
    for failed_write in [2, 1, 3] {
        let (f, mock, records, _task) = live_console(false).await;
        let before = records.lock().unwrap().clone();
        let fail_read = Arc::new(AtomicBool::new(false));
        let state = records.clone();
        let flag = fail_read.clone();
        Mock::given(method("GET"))
            .and(path("/proxy/network/api/s/default/rest/networkconf"))
            .respond_with(move |_: &wiremock::Request| {
                if flag.load(Ordering::SeqCst) {
                    ResponseTemplate::new(500)
                } else {
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"meta":{"rc":"ok"},"data":*state.lock().unwrap()}))
                }
            })
            .with_priority(1)
            .mount(&mock)
            .await;
        let state = records.clone();
        let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = writes.clone();
        let fail_after_write = fail_read.clone();
        Mock::given(method("PUT"))
            .and(path_regex(
                "/proxy/network/api/s/default/rest/networkconf/.*",
            ))
            .respond_with(move |request: &wiremock::Request| {
                let id = request.url.path_segments().unwrap().next_back().unwrap();
                let mut state = state.lock().unwrap();
                let resource = state.iter_mut().find(|r| r["_id"] == id).unwrap();
                let patch: Value = request.body_json().unwrap();
                resource
                    .as_object_mut()
                    .unwrap()
                    .extend(patch.as_object().unwrap().clone());
                if count.fetch_add(1, Ordering::SeqCst) + 1 == failed_write {
                    fail_after_write.store(true, Ordering::SeqCst);
                }
                ResponseTemplate::new(200)
                    .set_body_json(json!({"meta":{"rc":"ok"},"data":[resource]}))
            })
            .with_priority(1)
            .mount(&mock)
            .await;
        let socket = f.socket();
        let result = tokio::task::spawn_blocking(move || {
            live::run_with(
                &socket,
                |tool, inputs, timeout| {
                    let response = live::socket_call(&socket, tool, inputs, timeout);
                    if fail_read.swap(false, Ordering::SeqCst) {
                        let response = response.as_ref().expect("write response");
                        assert!(response["resource"].is_null());
                        assert!(
                            response["warnings"]
                                .as_array()
                                .unwrap()
                                .contains(&json!("Read-back failed; side effects are unknown"))
                        );
                    }
                    response
                },
                &AtomicBool::new(false),
                |_| {},
                |_| {},
            );
        })
        .await;
        let error = result
            .expect_err("missing update read-back was accepted")
            .into_panic();
        assert_eq!(
            error
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| error.downcast_ref::<String>().map(String::as_str)),
            Some("missing update read-back")
        );
        assert_eq!(writes.load(Ordering::SeqCst), failed_write);
        assert_eq!(*records.lock().unwrap(), before);
    }
}

#[tokio::test]
async fn live_missing_official_detail_withholds_vendor_message() {
    let (f, mock, _records, task) = live_console(false).await;
    let invented = ["official", "only", "fictional"].join("-");
    Mock::given(method("GET"))
        .and(path(
            "/proxy/network/integration/v1/sites/site-1/networks/overlap-external",
        ))
        .respond_with(ResponseTemplate::new(404))
        .with_priority(1)
        .mount(&mock)
        .await;
    let message = format!("refused {invented}");
    let count = std::sync::atomic::AtomicUsize::new(0);
    Mock::given(method("PUT"))
        .and(path(
            "/proxy/network/api/s/default/rest/networkconf/overlap",
        ))
        .respond_with(move |_: &wiremock::Request| {
            let status = if count.fetch_add(1, Ordering::SeqCst) == 0 {
                400
            } else {
                500
            };
            ResponseTemplate::new(status)
                .set_body_json(json!({"meta":{"rc":"error","msg":message}}))
        })
        .with_priority(1)
        .expect(2)
        .mount(&mock)
        .await;
    let o = f
        .cli(&["networks", "update", "overlap-external", "--vlan", "30"])
        .await;
    assert!(!o.status.success());
    let output = format!("{}{}", super::stdout(&o), super::stderr(&o));
    assert!(!output.contains(&invented));
    assert!(output.contains("HTTP 400: controller message withheld"));
    let mut mcp = super::start_write_mcp(&f).await;
    // Two detail reads may each exhaust all four retry delays.
    mcp.response_timeout = Duration::from_secs(15);
    let result = mcp
        .call(
            "networks_update",
            json!({"target":"overlap-external","vlan":30}),
        )
        .await;
    assert_eq!(result["isError"], true);
    assert!(!result.to_string().contains(&invented));
    assert_eq!(
        result["structuredContent"]["error"]["code"],
        "outcome_unknown"
    );
    let warnings = result["structuredContent"]["error"]["details"]["warnings"]
        .as_array()
        .unwrap();
    assert!(warnings.contains(&json!("HTTP 500: controller message withheld")));
    mcp.close().await;
    assert!(matches!(f.admin(Admin::Stop).await, WireResponse::Ok(_)));
    task.await.unwrap().unwrap();
    let vault = super::Vault::unlock(&f.options.paths, f.source.as_ref()).unwrap();
    let store = netman_core::store::Store::open(
        &f.options.db,
        &netman_core::store::DbKey::from_bytes(*vault.db_key()),
    )
    .unwrap();
    for (id, message) in [
        (1, "HTTP 400: controller message withheld"),
        (2, "HTTP 500: controller message withheld"),
    ] {
        assert_eq!(
            store.change(id).unwrap().unwrap().finish.error.as_deref(),
            Some(message)
        );
    }
}

#[tokio::test]
async fn live_unknown_update_settles_without_official_detail() {
    let (f, mock, records, _task) = live_console(false).await;
    let sent = Arc::new(AtomicBool::new(false));
    let flag = sent.clone();
    Mock::given(method("GET"))
        .and(path(
            "/proxy/network/integration/v1/sites/site-1/networks/overlap-external",
        ))
        .respond_with(move |_: &wiremock::Request| {
            if flag.load(Ordering::SeqCst) {
                ResponseTemplate::new(500)
            } else {
                ResponseTemplate::new(200)
                    .set_body_json(json!({"id":"overlap-external","name":"Mock overlap"}))
            }
        })
        .with_priority(1)
        .mount(&mock)
        .await;
    let state = records.clone();
    let flag = sent.clone();
    Mock::given(method("PUT"))
        .and(path(
            "/proxy/network/api/s/default/rest/networkconf/overlap",
        ))
        .respond_with(move |request: &wiremock::Request| {
            let patch: Value = request.body_json().unwrap();
            state
                .lock()
                .unwrap()
                .iter_mut()
                .find(|r| r["_id"] == "overlap")
                .unwrap()
                .as_object_mut()
                .unwrap()
                .extend(patch.as_object().unwrap().clone());
            flag.store(true, Ordering::SeqCst);
            ResponseTemplate::new(500)
        })
        .with_priority(1)
        .expect(1)
        .mount(&mock)
        .await;
    let flag = sent.clone();
    let state = records.clone();
    let recovered = Arc::new(AtomicBool::new(false));
    let read_ready = recovered.clone();
    Mock::given(method("GET"))
        .and(path("/proxy/network/api/s/default/rest/networkconf"))
        .respond_with(move |_: &wiremock::Request| {
            if flag.load(Ordering::SeqCst) && !read_ready.load(Ordering::SeqCst) {
                ResponseTemplate::new(500)
            } else {
                ResponseTemplate::new(200)
                    .set_body_json(json!({"meta":{"rc":"ok"},"data":*state.lock().unwrap()}))
            }
        })
        .with_priority(1)
        .mount(&mock)
        .await;
    let o = f
        .cli(&["networks", "update", "overlap-external", "--vlan", "30"])
        .await;
    assert_eq!(o.status.code(), Some(5));
    recovered.store(true, Ordering::SeqCst);
    let o = f.cli(&["--json", "changes", "show", "chg_0001"]).await;
    assert!(o.status.success());
    let change: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(change["finish"]["outcome"], "succeeded");
    assert_eq!(change["finish"]["after"]["settings"]["vlan"], 30);
}

#[tokio::test]
async fn fresh_read_preserves_refusal_and_withholds_controller_detail() {
    let (f, mock, _records, task) = live_console(false).await;
    let invented = ["official", "only", "fictional"].join("-");
    let count = std::sync::atomic::AtomicUsize::new(0);
    let response_text = invented.clone();
    Mock::given(method("GET"))
        .and(path(
            "/proxy/network/integration/v1/sites/site-1/networks/overlap-external",
        ))
        .respond_with(move |_: &wiremock::Request| {
            if count.fetch_add(1, Ordering::SeqCst).is_multiple_of(2) {
                ResponseTemplate::new(200)
                    .set_body_json(json!({"id":"overlap-external","name":"Mock overlap"}))
            } else {
                ResponseTemplate::new(401).set_body_json(json!({"message":response_text}))
            }
        })
        .with_priority(1)
        .expect(4)
        .mount(&mock)
        .await;
    let output = f
        .cli(&["networks", "update", "overlap-external", "--vlan", "30"])
        .await;
    assert!(!output.status.success());
    assert!(
        super::stderr(&output).contains("API key was refused"),
        "{}",
        super::stderr(&output)
    );
    assert!(!super::stderr(&output).contains(&invented));
    let mut mcp = super::start_write_mcp(&f).await;
    let result = mcp
        .call(
            "networks_update",
            json!({"target":"overlap-external","vlan":30}),
        )
        .await;
    assert_eq!(result["isError"], true);
    assert!(
        result["structuredContent"]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("API key was refused")
    );
    assert!(!result.to_string().contains(&invented));
    mcp.close().await;
    assert!(matches!(f.admin(Admin::Stop).await, WireResponse::Ok(_)));
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn live_sequence_retries_official_lists() {
    check_auxiliary_settlement(2, 0, true, "").await;
}

#[tokio::test]
async fn live_sequence_exhausts_official_list_retries_and_cleans_up() {
    check_auxiliary_settlement(5, 0, false, "vendor HTTP 422").await;
}

#[tokio::test]
async fn live_sequence_waits_for_official_policy_settlement() {
    check_auxiliary_settlement(0, 2, true, "").await;
}

#[tokio::test]
async fn live_sequence_rejects_lasting_official_policy_difference() {
    check_auxiliary_settlement(
        0,
        usize::MAX,
        false,
        "different names/count: unifi_firewall_policies_list",
    )
    .await;
}

async fn check_auxiliary_settlement(
    list_errors: usize,
    lingering: usize,
    succeeds: bool,
    message: &str,
) {
    let (f, mock, records, _task) =
        live_console_with_errors(false, None, list_errors, lingering).await;
    let before = records.lock().unwrap().clone();
    let socket = f.socket();
    let waits = Arc::new(std::sync::Mutex::new(Vec::new()));
    let wait_log = waits.clone();
    let result = tokio::task::spawn_blocking(move || {
        live::run_with(
            &socket,
            |tool, inputs, timeout| live::socket_call(&socket, tool, inputs, timeout),
            &AtomicBool::new(false),
            |delay| wait_log.lock().unwrap().push(delay),
            |_| {},
        );
    })
    .await;
    assert_eq!(*records.lock().unwrap(), before);
    assert_eq!(
        result.is_ok(),
        succeeds,
        "list errors {list_errors}, lingering {lingering}"
    );
    if let Err(error) = result {
        let panic = error.into_panic();
        assert!(panic.downcast_ref::<String>().unwrap().contains(message));
    }
    {
        let waits = waits.lock().unwrap();
        if lingering == 2 {
            assert_eq!(*waits, vec![Duration::from_secs(3); 2]);
        } else if lingering == usize::MAX {
            assert_eq!(waits.iter().sum::<Duration>(), Duration::from_secs(15));
        }
    }
    let requests = mock.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.method.as_str() == "DELETE")
            .count(),
        if list_errors > 4 { 1 } else { 2 }
    );
}
