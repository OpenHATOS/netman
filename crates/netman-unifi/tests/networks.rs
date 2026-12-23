use netman_core::{
    adapter::{Adapter, GuardFinding, Planned},
    catalog::Verb,
    config::ControllerConfig,
    error::{Delivery, Error},
    model::{Kind, Resource, Settings},
    store::Action,
};
use netman_unifi::UnifiAdapter;
use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_json, method, path},
};

fn settings(v: Value) -> Settings {
    let Value::Object(settings) = v else {
        panic!("expected settings object")
    };
    settings
}
fn adapter(s: &MockServer) -> UnifiAdapter {
    adapter_with_timeout(s, std::time::Duration::from_secs(30))
}
fn adapter_with_timeout(s: &MockServer, timeout: std::time::Duration) -> UnifiAdapter {
    UnifiAdapter::connect_with_timeout(
        &ControllerConfig {
            vendor: "unifi".into(),
            url: s.uri().parse().unwrap(),
            site: "default".into(),
            api_key_secret: "reference".into(),
            ca_file: None,
            tls_insecure: false,
        },
        "invented-value".into(),
        timeout,
    )
    .unwrap()
}
fn current() -> Resource {
    Resource {
        kind: Kind::Networks,
        id: "external-42".into(),
        name: "lab".into(),
        settings: settings(
            json!({"_id":"internal-42","external_id":"external-42","purpose":"corporate","vlan":20}),
        ),
        official: None,
    }
}
fn map(a: &UnifiAdapter, verb: Verb, v: Value) -> Result<Settings, Error> {
    a.settings_from_inputs(Kind::Networks, verb, &settings(v))
}
async fn write(
    s: &MockServer,
    verb: &str,
    endpoint: &str,
    body: Value,
    response: ResponseTemplate,
) {
    Mock::given(method(verb))
        .and(path(endpoint))
        .and(body_json(body))
        .respond_with(response)
        .expect(1)
        .mount(s)
        .await;
}
fn ok() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(
        json!({"meta":{"rc":"ok"},"data":[{"external_id":"external-42","_id":"internal-42"}]}),
    )
}
const LEGACY: &str = "/proxy/network/api/s/default/rest/networkconf";
#[tokio::test]
async fn update_sends_only_changed_keys() {
    let s = MockServer::start().await;
    let a = adapter(&s);
    write(
        &s,
        "PUT",
        &format!("{LEGACY}/internal-42"),
        json!({"vlan":30,"vlan_enabled":true}),
        ok(),
    )
    .await;
    a.update(
        &current(),
        &map(&a, Verb::Update, json!({"vlan":30})).unwrap(),
    )
    .await
    .unwrap();
}
#[tokio::test]
async fn create_builds_a_corporate_network() {
    let s = MockServer::start().await;
    let a = adapter(&s);
    write(&s,"POST",LEGACY,json!({"name":"lab","vlan":50,"vlan_enabled":true,"ip_subnet":"192.168.50.1/24","purpose":"corporate","networkgroup":"LAN"}),ok()).await;
    a.create(
        Kind::Networks,
        &map(
            &a,
            Verb::Create,
            json!({"name":"lab","vlan":50,"subnet":"192.168.50.1/24"}),
        )
        .unwrap(),
    )
    .await
    .unwrap();
}
#[tokio::test]
async fn create_without_subnet_is_vlan_only() {
    let s = MockServer::start().await;
    let a = adapter(&s);
    write(&s,"POST",LEGACY,json!({"name":"lab","vlan":50,"vlan_enabled":true,"purpose":"vlan-only","networkgroup":"LAN"}),ok()).await;
    a.create(
        Kind::Networks,
        &map(&a, Verb::Create, json!({"name":"lab","vlan":50})).unwrap(),
    )
    .await
    .unwrap();
}
#[tokio::test]
async fn create_returns_external_id() {
    let s = MockServer::start().await;
    let a = adapter(&s);
    let restored = json!({"name":"lab","purpose":"guest","custom":true});
    write(&s, "POST", LEGACY, restored.clone(), ok()).await;
    let mut snapshot = settings(restored);
    snapshot.extend(settings(json!({"_id":"old-internal","external_id":"old-external","site_id":"old-site","legacy_id":"old-legacy","attr_no_edit":false})));
    assert_eq!(
        a.create(Kind::Networks, &snapshot).await.unwrap(),
        "external-42"
    );
}
#[tokio::test]
async fn delete_uses_official_route_without_force() {
    let s = MockServer::start().await;
    let a = adapter(&s);
    Mock::given(method("GET"))
        .and(path("/proxy/network/integration/v1/sites"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"data":[{"id":"site-42","internalReference":"default"}],"totalCount":1}),
        ))
        .mount(&s)
        .await;
    Mock::given(method("DELETE"))
        .and(path(
            "/proxy/network/integration/v1/sites/site-42/networks/external-42",
        ))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&s)
        .await;
    a.delete(&current()).await.unwrap();
    let requests = s.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests[1].url.query().is_none());
}
#[tokio::test]
async fn inputs_are_validated() {
    let s = MockServer::start().await;
    let a = adapter(&s);
    for v in [
        json!({"vlan":0}),
        json!({"vlan":1}),
        json!({"vlan":4095}),
        json!({"dhcp_start":"192.168.50.20","dhcp_stop":"192.168.50.10"}),
        json!({"subnet":"192.168.50.0/24"}),
        json!({"subnet":"banana"}),
        json!({"subnet":"192.168.50.1/24","dhcp_start":"192.168.51.2"}),
        json!({"subnet":"192.168.50.1/24","dhcp_start":"192.168.50.20","dhcp_stop":"192.168.50.10"}),
    ] {
        assert!(matches!(map(&a, Verb::Update, v), Err(Error::Usage(_))));
    }
}
#[tokio::test]
async fn read_only_settings_are_refused() {
    let s = MockServer::start().await;
    let a = adapter(&s);
    for key in ["_id", "purpose", "legacy_id"] {
        assert!(
            matches!(map(&a,Verb::Update,json!({"settings":{key:"x"}})),Err(Error::Usage(m)) if m.contains(key))
        );
    }
    assert!(matches!(
        map(&a, Verb::Update, json!({"vlan":30,"settings":{"vlan":40}})),
        Err(Error::Usage(_))
    ));
}
#[tokio::test]
async fn guard_findings_for_unprotected_networks() {
    let s = MockServer::start().await;
    let a = adapter(&s);
    Mock::given(method("GET"))
        .and(path(LEGACY))
        .respond_with(ok())
        .mount(&s)
        .await;
    for action in [Action::Create, Action::Update, Action::Delete] {
        let r = current();
        let finding = a
            .guard(&Planned {
                action,
                kind: Kind::Networks,
                current: Some(&r),
                patch: &Settings::new(),
            })
            .await
            .unwrap();
        if action == Action::Create {
            assert_eq!(finding, GuardFinding::Safe);
        } else {
            assert!(matches!(finding,GuardFinding::Risky(r) if r.join(" ").contains("connection")));
        }
    }
}

#[tokio::test]
async fn guards_and_protected_networks() {
    let s = MockServer::start().await;
    let a = adapter(&s);
    for (key, value, update_blocked, delete_blocked) in [
        ("attr_no_delete", json!(true), false, true),
        ("attr_no_edit", json!(true), true, false),
        ("attr_hidden_id", json!(true), false, true),
        ("purpose", json!("wan"), true, true),
        ("purpose", json!("remote-user-vpn"), true, true),
    ] {
        s.reset().await;
        let mut r = current();
        r.settings.insert(key.into(), value);
        Mock::given(method("PUT"))
            .respond_with(ok())
            .mount(&s)
            .await;
        Mock::given(method("GET"))
            .and(path("/proxy/network/integration/v1/sites"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"data":[{"id":"site-42","internalReference":"default"}],"totalCount":1}),
            ))
            .mount(&s)
            .await;
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&s)
            .await;
        for (action, blocked) in [
            (Action::Update, update_blocked),
            (Action::Delete, delete_blocked),
        ] {
            let finding = a
                .guard(&Planned {
                    action,
                    kind: Kind::Networks,
                    current: Some(&r),
                    patch: &Settings::new(),
                })
                .await;
            if blocked {
                assert!(
                    matches!(finding, Ok(GuardFinding::Protected(reason)) if reason.contains(key))
                );
            } else {
                assert!(matches!(finding, Ok(GuardFinding::Risky(_))));
            }
            let result = if action == Action::Update {
                a.update(&r, &settings(json!({"vlan":30}))).await
            } else {
                a.delete(&r).await
            };
            if blocked {
                assert!(
                    matches!(result,Err(e) if e.delivery==Delivery::Rejected && e.message.contains(key))
                );
            } else {
                result.unwrap();
            }
        }
        let requests = s.received_requests().await.unwrap();
        assert_eq!(
            requests
                .iter()
                .filter(|r| r.method.as_str() == "PUT")
                .count(),
            usize::from(!update_blocked)
        );
        assert_eq!(
            requests
                .iter()
                .filter(|r| r.method.as_str() == "DELETE")
                .count(),
            usize::from(!delete_blocked)
        );
    }
    s.reset().await;
    let mut r = current();
    r.settings.remove("external_id");
    assert!(
        a.delete(&r)
            .await
            .unwrap_err()
            .message
            .contains("external_id")
    );
    assert!(s.received_requests().await.unwrap().is_empty());
}
#[tokio::test]
async fn delivery_and_reason() {
    let s = MockServer::start().await;
    let a = adapter(&s);
    for (status, body, delivery, reason) in [
        (
            200,
            json!({"meta":{"rc":"error","msg":"network in use"}}),
            Delivery::Rejected,
            "network in use",
        ),
        (
            400,
            json!({"meta":{"msg":"invalid range"}}),
            Delivery::Rejected,
            "invalid range",
        ),
        (
            200,
            json!({"error":{"code":403,"message":"permission denied"}}),
            Delivery::Rejected,
            "permission denied",
        ),
        (
            200,
            json!({"error":{"code":500,"message":"internal error"}}),
            Delivery::Unknown,
            "internal error",
        ),
        (
            503,
            json!({"meta":{"msg":"busy"}}),
            Delivery::Unknown,
            "busy",
        ),
    ] {
        s.reset().await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .expect(1)
            .mount(&s)
            .await;
        let e = a
            .update(&current(), &settings(json!({"vlan":30})))
            .await
            .unwrap_err();
        assert_eq!(e.delivery, delivery);
        assert!(e.message.contains(reason), "{}", e.message);
        assert_eq!(s.received_requests().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn official_refusal_keeps_code_and_preview_reason() {
    let s = MockServer::start().await;
    let a = adapter(&s);
    Mock::given(method("GET"))
        .and(path("/proxy/network/integration/v1/sites"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"data":[{"id":"site-42","internalReference":"default"}],"totalCount":1}),
        ))
        .mount(&s)
        .await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(409).set_body_string(format!(
            r#"{{"code":"IN_USE","message":"network in use","extra":"{}"}}"#,
            "x".repeat(300)
        )))
        .expect(1)
        .mount(&s)
        .await;
    let e = a.delete(&current()).await.unwrap_err();
    assert_eq!(e.delivery, Delivery::Rejected);
    assert!(
        e.message.contains("IN_USE")
            && e.message.contains("network in use")
            && e.message.contains("cut short")
    );
    assert_eq!(s.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn connection_failure_is_not_sent() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    drop(listener);
    let a = UnifiAdapter::connect(
        &ControllerConfig {
            vendor: "unifi".into(),
            url,
            site: "default".into(),
            api_key_secret: "reference".into(),
            ca_file: None,
            tls_insecure: false,
        },
        "invented-value".into(),
    )
    .unwrap();
    assert_eq!(
        a.update(&current(), &settings(json!({"vlan":30})))
            .await
            .unwrap_err()
            .delivery,
        Delivery::NotSent
    );
}

#[tokio::test]
async fn timeout_after_write_is_unknown() {
    let s = MockServer::start().await;
    let a = adapter_with_timeout(&s, std::time::Duration::from_millis(100));
    Mock::given(method("PUT"))
        .respond_with(ok().set_delay(std::time::Duration::from_millis(500)))
        .expect(1)
        .mount(&s)
        .await;
    let start = std::time::Instant::now();
    let e = a
        .update(&current(), &settings(json!({"vlan":30})))
        .await
        .unwrap_err();
    assert_eq!(e.delivery, Delivery::Unknown);
    assert_eq!(s.received_requests().await.unwrap().len(), 1);
    assert!(start.elapsed() < std::time::Duration::from_secs(1));
}

#[tokio::test]
async fn engine_checks_guard_before_network_write() {
    use netman_core::{
        catalog::find,
        engine::{ChangeOptions, Engine, Request},
        store::{DbKey, Interface, Origin, Scope, Store},
    };
    use std::sync::Arc;
    let s = MockServer::start().await;
    let r = current();
    Mock::given(method("GET"))
        .and(path(LEGACY))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"meta":{"rc":"ok"},"data":[r.settings]})),
        )
        .mount(&s)
        .await;
    Mock::given(method("GET"))
        .and(path("/proxy/network/integration/v1/sites"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"data":[{"id":"site-42","internalReference":"default"}],"totalCount":1}),
        ))
        .mount(&s)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/proxy/network/integration/v1/sites/site-42/networks/external-42",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id":"external-42"})))
        .mount(&s)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::new(
        Scope {
            controller: "test".into(),
            site: "default".into(),
        },
        Arc::new(adapter(&s)),
        Arc::new(Store::open(&dir.path().join("test.db"), &DbKey::from_bytes([9; 32])).unwrap()),
    );
    let request = |force| Request {
        inputs: settings(json!({"target":"external-42","vlan":30})),
        options: ChangeOptions {
            force,
            ..Default::default()
        },
        origin: Origin {
            interface: Interface::Cli,
            os_user: "tester".into(),
            pid: 1,
            client: None,
            actor: None,
            reason: None,
        },
    };
    let op = find("networks_update").unwrap();
    assert!(matches!(
        engine.execute(op, request(false)).await,
        Err(Error::Refused { .. })
    ));
    assert!(
        s.received_requests()
            .await
            .unwrap()
            .iter()
            .all(|r| r.method.as_str() == "GET")
    );
    write(
        &s,
        "PUT",
        &format!("{LEGACY}/internal-42"),
        json!({"vlan":30,"vlan_enabled":true}),
        ok(),
    )
    .await;
    let result = engine.execute(op, request(true)).await.unwrap();
    assert_eq!(result["status"], "changed");
}

#[tokio::test]
async fn broken_connection_after_write_is_unknown() {
    use std::io::{BufRead, BufReader, Read};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with("PUT "));
        let mut length = 0;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse::<usize>().unwrap();
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"vlan":30})
        );
        // Drop the connection after recording the full request, before replying.
        drop(reader);
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
    });
    let a = UnifiAdapter::connect(
        &ControllerConfig {
            vendor: "unifi".into(),
            url,
            site: "default".into(),
            api_key_secret: "reference".into(),
            ca_file: None,
            tls_insecure: false,
        },
        "invented-value".into(),
    )
    .unwrap();
    let e = a
        .update(&current(), &settings(json!({"vlan":30})))
        .await
        .unwrap_err();
    assert_eq!(e.delivery, Delivery::Unknown);
    server.join().unwrap();
}

#[tokio::test]
async fn settings_vendor_keys_and_create_purpose() {
    let s = MockServer::start().await;
    let a = adapter(&s);
    let mapped = map(
        &a,
        Verb::Create,
        json!({"name":"lab","settings":{"vlan":50}}),
    )
    .unwrap();
    assert_eq!(
        Value::Object(mapped),
        json!({"name":"lab","vlan":50,"vlan_enabled":true,"purpose":"vlan-only","networkgroup":"LAN"})
    );
    assert_eq!(
        map(
            &a,
            Verb::Update,
            json!({"vlan":50,"settings":{"vlan_enabled":false}})
        )
        .unwrap()["vlan_enabled"],
        false
    );
    for (key, vendor) in [
        ("subnet", "ip_subnet"),
        ("dhcp", "dhcpd_enabled"),
        ("dhcp_start", "dhcpd_start"),
        ("dhcp_stop", "dhcpd_stop"),
    ] {
        assert!(
            matches!(map(&a,Verb::Update,json!({"settings":{key:"x"}})),Err(Error::Usage(m)) if m.contains(vendor))
        );
    }
    assert!(
        matches!(map(&a,Verb::Create,json!({"name":"lab","settings":{"purpose":"wan"}})),Err(Error::Usage(m)) if m.contains("purpose"))
    );
    assert!(netman_core::model::matches(
        a.schema(Kind::Wifi).read_only,
        "legacy_id"
    ));
}

#[tokio::test]
async fn create_reason_preserves_name_but_hides_secret() {
    let s = MockServer::start().await;
    let a = adapter(&s);
    let invented = "invented-sensitive-value";
    let body = settings(json!({"name":"lab","purpose":"guest","nested":{"password":invented}}));
    for (message, visible) in [("network lab already exists", true), (invented, false)] {
        s.reset().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({"meta":{"msg":message}})))
            .expect(1)
            .mount(&s)
            .await;
        let e = a.create(Kind::Networks, &body).await.unwrap_err();
        assert_eq!(e.message.contains(message), visible);
        assert_eq!(s.received_requests().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn create_resolves_external_id_by_internal_id() {
    let s = MockServer::start().await;
    let a = adapter(&s);
    let body = json!({"name":"lab","purpose":"guest"});
    for found in [true, false] {
        s.reset().await;
        write(
            &s,
            "POST",
            LEGACY,
            body.clone(),
            ResponseTemplate::new(200)
                .set_body_json(json!({"meta":{"rc":"ok"},"data":[{"_id":"internal-42"}]})),
        )
        .await;
        let rows = if found {
            json!([{"_id":"other-id","external_id":"other-external","name":"lab"},{"_id":"internal-42","external_id":"external-42","name":"lab"}])
        } else {
            json!([{"_id":"other-id","external_id":"other-external","name":"lab"}])
        };
        Mock::given(method("GET"))
            .and(path(LEGACY))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"meta":{"rc":"ok"},"data":rows})),
            )
            .mount(&s)
            .await;
        let result = a.create(Kind::Networks, &settings(body.clone())).await;
        if found {
            assert_eq!(result.unwrap(), "external-42");
        } else {
            assert!(
                matches!(result,Err(e) if e.delivery==Delivery::Unknown && e.message.contains("external_id"))
            );
        }
        assert_eq!(
            s.received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|r| r.method.as_str() == "POST")
                .count(),
            1
        );
    }
}

use netman_core::{
    catalog::find,
    engine::{ChangeOptions, Engine, Request},
    store::{DbKey, Interface, Origin, Scope, Store},
};
use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};

fn engine(s: &MockServer, dir: &tempfile::TempDir) -> Engine {
    Engine::new(
        Scope {
            controller: "test".into(),
            site: "default".into(),
        },
        Arc::new(adapter(s)),
        Arc::new(Store::open(&dir.path().join("test.db"), &DbKey::from_bytes([9; 32])).unwrap()),
    )
}
fn request(inputs: Value, force: bool, dry_run: bool) -> Request {
    Request {
        inputs: settings(inputs),
        options: ChangeOptions {
            force,
            dry_run,
            ..Default::default()
        },
        origin: Origin {
            interface: Interface::Cli,
            os_user: "tester".into(),
            pid: 1,
            client: None,
            actor: None,
            reason: None,
        },
    }
}
async fn site_mock(s: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/proxy/network/integration/v1/sites"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"data":[{"id":"site-42","internalReference":"default"}],"totalCount":1}),
        ))
        .mount(s)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/proxy/network/integration/v1/sites/site-42/networks/external-42",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id":"external-42"})))
        .mount(s)
        .await;
}
#[tokio::test]
async fn protected_network_refuses_before_dry_run_or_history() {
    let s = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(&s, &dir);
    site_mock(&s).await;
    let mut r = current();
    r.settings.extend(settings(
        json!({"attr_no_edit":true,"attr_no_delete":true,"vlan_enabled":true}),
    ));
    Mock::given(method("GET"))
        .and(path(LEGACY))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"meta":{"rc":"ok"},"data":[r.settings]})),
        )
        .mount(&s)
        .await;
    for (op, inputs, key) in [
        (
            "networks_update",
            json!({"target":"external-42","vlan":30}),
            "attr_no_edit",
        ),
        (
            "networks_update",
            json!({"target":"external-42","vlan":20}),
            "attr_no_edit",
        ),
        (
            "networks_delete",
            json!({"target":"external-42"}),
            "attr_no_delete",
        ),
    ] {
        for dry in [true, false] {
            let e = engine
                .execute(find(op).unwrap(), request(inputs.clone(), true, dry))
                .await
                .unwrap_err();
            assert!(matches!(e, Error::Protected { reason } if reason.contains(key)));
        }
    }
    let history = engine
        .execute(
            find("changes_list").unwrap(),
            request(json!({}), false, false),
        )
        .await
        .unwrap();
    assert_eq!(history["items"], json!([]));
    assert!(
        s.received_requests()
            .await
            .unwrap()
            .iter()
            .all(|r| r.method.as_str() == "GET")
    );
}

#[tokio::test]
async fn undo_delete_recreates_exact_stored_settings() {
    let s = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(&s, &dir);
    site_mock(&s).await;
    let restored = json!({"name":"lab","purpose":"guest","networkgroup":"GUEST","ip_subnet":"192.168.50.1/24","dhcpd_enabled":true,"dhcpd_start":"192.168.50.10","dhcpd_stop":"192.168.50.20","vlan":50,"custom":true});
    let mut record = settings(restored.clone());
    record.extend(settings(json!({"_id":"internal-42","external_id":"external-42","legacy_id":"legacy-42","site_id":"site-42","attr_no_edit":false})));
    let state = Arc::new(AtomicU8::new(0));
    let read_state = state.clone();
    Mock::given(method("GET"))
        .and(path(LEGACY))
        .respond_with(move |_: &wiremock::Request| {
            let rows = if read_state.load(Ordering::SeqCst) == 1 {
                json!([])
            } else {
                json!([record])
            };
            ResponseTemplate::new(200).set_body_json(json!({"meta":{"rc":"ok"},"data":rows}))
        })
        .mount(&s)
        .await;
    let delete_state = state.clone();
    Mock::given(method("DELETE"))
        .and(path(
            "/proxy/network/integration/v1/sites/site-42/networks/external-42",
        ))
        .respond_with(move |_: &wiremock::Request| {
            delete_state.store(1, Ordering::SeqCst);
            ResponseTemplate::new(204)
        })
        .expect(1)
        .mount(&s)
        .await;
    Mock::given(method("POST"))
        .and(path(LEGACY))
        .and(body_json(restored))
        .respond_with(move |_: &wiremock::Request| {
            state.store(2, Ordering::SeqCst);
            ok()
        })
        .expect(1)
        .mount(&s)
        .await;
    let deleted = engine
        .execute(
            find("networks_delete").unwrap(),
            request(json!({"target":"external-42"}), true, false),
        )
        .await
        .unwrap();
    assert!(matches!(
        engine
            .execute(
                find("undo").unwrap(),
                request(json!({"target":deleted["change_id"]}), false, false)
            )
            .await,
        Err(Error::Refused { .. })
    ));
    let undone = engine
        .execute(
            find("undo").unwrap(),
            request(json!({"target":deleted["change_id"]}), true, false),
        )
        .await
        .unwrap();
    assert_eq!(undone["status"], "changed");
    let history = engine
        .execute(
            find("changes_list").unwrap(),
            request(json!({}), false, false),
        )
        .await
        .unwrap();
    assert_eq!(
        history["items"][0]["finish"]["after"]["official"]["id"],
        "external-42"
    );
    assert_eq!(undone["official_changes"], json!([]));
    assert_eq!(
        s.received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method.as_str() == "POST")
            .count(),
        1
    );
}

#[tokio::test]
async fn unresolved_external_id_remains_unknown_in_pipeline() {
    let s = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(&s, &dir);
    let state = Arc::new(AtomicU8::new(0));
    let read_state = state.clone();
    Mock::given(method("GET")).and(path(LEGACY)).respond_with(move |_: &wiremock::Request| {
        let rows=if read_state.load(Ordering::SeqCst)==0 {json!([])} else {json!([{"_id":"internal-42","name":"lab","purpose":"vlan-only","networkgroup":"LAN","vlan":50,"vlan_enabled":true}])};
        ResponseTemplate::new(200).set_body_json(json!({"meta":{"rc":"ok"},"data":rows}))
    }).mount(&s).await;
    Mock::given(method("POST")).and(path(LEGACY)).and(body_json(json!({"name":"lab","purpose":"vlan-only","networkgroup":"LAN","vlan":50,"vlan_enabled":true}))).respond_with(move |_: &wiremock::Request| {
        state.store(1,Ordering::SeqCst);
        ResponseTemplate::new(200).set_body_json(json!({"meta":{"rc":"ok"},"data":[{"_id":"internal-42"}]}))
    }).expect(1).mount(&s).await;
    let e = engine
        .execute(
            find("networks_create").unwrap(),
            request(json!({"name":"lab","vlan":50}), false, false),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(e,Error::OutcomeUnknown{warnings,..} if warnings.iter().any(|w|w.contains("external_id")))
    );
    let history = engine
        .execute(
            find("changes_list").unwrap(),
            request(json!({}), false, false),
        )
        .await
        .unwrap();
    assert_eq!(history["items"][0]["finish"]["outcome"], "unknown");
    assert!(history["items"][0]["new"]["vendor_id"].is_null());
    assert_eq!(
        s.received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method.as_str() == "POST")
            .count(),
        1
    );
}

#[test]
fn connect_rejects_nonloopback_http() {
    let cfg = ControllerConfig {
        vendor: "unifi".into(),
        url: "http://example.invalid".parse().unwrap(),
        site: "default".into(),
        api_key_secret: "reference".into(),
        ca_file: None,
        tls_insecure: false,
    };
    assert!(
        matches!(UnifiAdapter::connect(&cfg, "invented-value".into()), Err(Error::Config(message)) if message.contains("HTTPS"))
    );
}

#[tokio::test]
async fn combined_dhcp_rules_apply_before_dry_run_and_send() {
    let s = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(&s, &dir);
    site_mock(&s).await;
    let mut r = current();
    r.settings.extend(settings(
        json!({"ip_subnet":"192.0.2.1/24","dhcpd_start":"192.0.2.20","dhcpd_stop":"192.0.2.50"}),
    ));
    Mock::given(method("GET"))
        .and(path(LEGACY))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"meta":{"rc":"ok"},"data":[r.settings]})),
        )
        .mount(&s)
        .await;
    for patch in [
        json!({"target":"external-42","dhcp_start":"192.0.2.60"}),
        json!({"target":"external-42","dhcp_stop":"192.0.2.10"}),
        json!({"target":"external-42","subnet":"198.51.100.1/24"}),
        json!({"target":"external-42","dhcp_stop":"198.51.100.10"}),
    ] {
        for dry in [true, false] {
            let error = engine
                .execute(
                    find("networks_update").unwrap(),
                    request(patch.clone(), true, dry),
                )
                .await
                .unwrap_err();
            assert!(error.to_string().contains("dhcp"), "{error}");
        }
    }
    assert!(
        s.received_requests()
            .await
            .unwrap()
            .iter()
            .all(|r| r.method.as_str() == "GET")
    );
}

#[tokio::test]
async fn combined_dhcp_rules_skip_untouched_and_missing_values() {
    let server = MockServer::start().await;
    let adapter = adapter(&server);
    let mut current = current();
    current.settings.extend(settings(
        json!({"ip_subnet":"192.0.2.1/24","dhcpd_start":"192.0.2.60","dhcpd_stop":"192.0.2.20"}),
    ));
    let change = settings(json!({"vlan":30}));
    adapter.validate_update(&current, &change).unwrap();
    write(
        &server,
        "PUT",
        &format!("{LEGACY}/internal-42"),
        json!(change),
        ok(),
    )
    .await;
    adapter.update(&current, &change).await.unwrap();

    // A subnet-only edit does not check the ordering of two old DHCP endpoints.
    adapter
        .validate_update(&current, &settings(json!({"ip_subnet":"192.0.2.1/25"})))
        .unwrap();
    let start = settings(json!({"dhcpd_start":"192.0.2.50"}));
    assert!(adapter.validate_update(&current, &start).is_err());
    for value in [None, Some(json!("")), Some(Value::Null)] {
        current.settings.remove("dhcpd_stop");
        if let Some(value) = value {
            current.settings.insert("dhcpd_stop".into(), value);
        }
        adapter.validate_update(&current, &start).unwrap();
    }
    current.settings.remove("ip_subnet");
    adapter.validate_update(&current, &start).unwrap();
}

#[tokio::test]
async fn reversal_can_clear_dhcp_endpoint_but_user_input_cannot() {
    let server = MockServer::start().await;
    let adapter = adapter(&server);
    let current = current();
    for value in [Value::Null, json!("")] {
        let patch = settings(json!({"dhcpd_start":value}));
        assert!(
            adapter
                .settings_from_inputs(
                    Kind::Networks,
                    Verb::Update,
                    &settings(json!({"dhcp_start":value}))
                )
                .is_err()
        );
        adapter.validate_update(&current, &patch).unwrap();
        write(
            &server,
            "PUT",
            &format!("{LEGACY}/internal-42"),
            json!(patch),
            ok(),
        )
        .await;
        adapter.update(&current, &patch).await.unwrap();
    }
    assert!(
        adapter
            .settings_from_inputs(
                Kind::Networks,
                Verb::Update,
                &settings(json!({"dhcp_start":"invalid"}))
            )
            .is_err()
    );
}

#[tokio::test]
async fn post_write_official_detail_is_kept() {
    for (baseline_missing, status) in [
        (false, 200),
        (false, 404),
        (false, 403),
        (true, 200),
        (true, 404),
    ] {
        let fail = status != 200;
        let s = MockServer::start().await;
        let dir = tempfile::tempdir().unwrap();
        let engine = engine(&s, &dir);
        let state = Arc::new(AtomicU8::new(0));
        let read_state = state.clone();
        Mock::given(method("GET")).and(path(LEGACY)).respond_with(move |_: &wiremock::Request| {
            let vlan = if read_state.load(Ordering::SeqCst)==0 {20} else {30};
            ResponseTemplate::new(200).set_body_json(json!({"meta":{"rc":"ok"},"data":[{"_id":"internal-42","external_id":"external-42","name":"lab","purpose":"corporate","vlan":vlan,"vlan_enabled":true}]}))
        }).mount(&s).await;
        Mock::given(method("GET"))
            .and(path("/proxy/network/integration/v1/sites"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"data":[{"id":"site-42","internalReference":"default"}],"totalCount":1}),
            ))
            .mount(&s)
            .await;
        let detail_state = state.clone();
        Mock::given(method("GET")).and(path("/proxy/network/integration/v1/sites/site-42/networks/external-42")).respond_with(move |_: &wiremock::Request| {
            let after = detail_state.load(Ordering::SeqCst)!=0;
            // The new value contains the old one, so redaction must replace the longer first.
            let invented = if after { "invented-0-longer" } else { "invented-0" };
            if !after && baseline_missing { return ResponseTemplate::new(404); }
            if after && fail { return ResponseTemplate::new(status); }
            let short = if after { ["p", "in"].concat() } else { ["k", "ey"].concat() };
            ResponseTemplate::new(200).set_body_json(json!({"id":"external-42","vlanId":if after {30} else {20},"officialOnly":after,"privateKey":invented,"token":short,"note":format!("uses {invented} {short} pinwheel")}))
        }).mount(&s).await;
        Mock::given(method("PUT"))
            .and(path(format!("{LEGACY}/internal-42")))
            .respond_with(move |_: &wiremock::Request| {
                state.fetch_xor(1, Ordering::SeqCst);
                ok()
            })
            .expect(if fail || baseline_missing { 1 } else { 2 })
            .mount(&s)
            .await;
        let result = engine
            .execute(
                find("networks_update").unwrap(),
                request(json!({"target":"external-42","vlan":30}), true, false),
            )
            .await
            .unwrap();
        assert_eq!(result["status"], "changed");
        assert_eq!(result["side_effects"], json!([]));
        if baseline_missing {
            assert_eq!(
                result["warnings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|warning| warning.contains("official record"))
                    .collect::<Vec<_>>(),
                [
                    "The controller's official record was not available before the change; differences only shown there are unknown"
                ]
            );
            assert_eq!(result["official_changes"], json!([]));
            continue;
        }
        assert_eq!(result["warnings"].as_array().unwrap().iter().any(|w| w == "The controller's official record could not be read after the change; differences only shown there are unknown"), fail);
        assert_official_history(&engine, &result, fail).await;
        if !fail {
            assert_official_undo(&engine, &s, &result).await;
        }
    }
}

async fn assert_official_history(engine: &Engine, result: &Value, fail: bool) {
    let history = engine
        .execute(
            find("changes_list").unwrap(),
            request(json!({}), false, false),
        )
        .await
        .unwrap();
    let after = &history["items"][0]["finish"]["after"];
    assert_eq!(after["settings"]["vlan"], 30);
    assert_eq!(history["items"][0]["expected_after"]["vlan"], 30);
    assert!(
        history["items"][0]["expected_after"]
            .get("officialOnly")
            .is_none()
    );
    if fail {
        assert_eq!(result["official_changes"], json!([]));
        assert!(after["official"].is_null());
    } else {
        assert_eq!(after["official"]["officialOnly"], true);
        assert_eq!(
            history["items"][0]["new"]["before"]["official"]["officialOnly"],
            false
        );
        let changes = result["official_changes"].as_array().unwrap();
        assert_eq!(after["official"]["privateKey"], "[redacted]");
        assert_eq!(
            after["official"]["note"],
            "uses [redacted] [redacted] pinwheel"
        );
        assert_eq!(
            result["resource"]["official"]["note"],
            "uses [redacted] [redacted] pinwheel"
        );
        assert!(changes.iter().any(|d| d["path"] == "privateKey"
            && d["before"] == "[redacted]"
            && d["after"] == "[redacted]"));
        assert!(
            changes
                .iter()
                .any(|d| d["path"] == "officialOnly" && d["after"] == true)
        );
        assert!(changes.iter().any(|d| d["path"] == "note"
            && d["before"] == "uses [redacted] [redacted] pinwheel"
            && d["after"] == "uses [redacted] [redacted] pinwheel"));
    }
}

async fn assert_official_undo(engine: &Engine, s: &MockServer, result: &Value) {
    let undone = engine
        .execute(
            find("undo").unwrap(),
            request(json!({"target":result["change_id"]}), true, false),
        )
        .await
        .unwrap();
    assert_eq!(undone["status"], "changed");
    let requests = s.received_requests().await.unwrap();
    let undo_write = requests
        .iter()
        .rfind(|r| r.method.as_str() == "PUT")
        .unwrap();
    let body: Value = serde_json::from_slice(&undo_write.body).unwrap();
    assert_eq!(body["vlan"], 20);
    assert!(body.get("officialOnly").is_none());
    assert!(body.get("privateKey").is_none());
}
