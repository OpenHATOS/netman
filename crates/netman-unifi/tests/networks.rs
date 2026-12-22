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
    UnifiAdapter::connect(
        &ControllerConfig {
            vendor: "unifi".into(),
            url: s.uri().parse().unwrap(),
            site: "default".into(),
            api_key_secret: "reference".into(),
            ca_file: None,
            tls_insecure: false,
        },
        "invented-value".into(),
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
    snapshot.extend(settings(json!({"_id":"old-internal","external_id":"old-external","site_id":"old-site","attr_no_edit":false})));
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
    for key in ["_id", "purpose"] {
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
async fn guards_and_protected_networks() {
    let s = MockServer::start().await;
    let a = adapter(&s);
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
    for key in [
        "attr_no_delete",
        "attr_no_edit",
        "attr_hidden_id",
        "purpose",
    ] {
        let mut r = current();
        r.settings.insert(
            key.into(),
            if key == "purpose" {
                json!("wan")
            } else {
                json!(true)
            },
        );
        assert_eq!(
            a.update(&r, &Settings::new()).await.unwrap_err().delivery,
            Delivery::Rejected
        );
        assert_eq!(a.delete(&r).await.unwrap_err().delivery, Delivery::Rejected);
    }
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
    let a = adapter(&s);
    Mock::given(method("PUT"))
        .respond_with(ok().set_delay(std::time::Duration::from_secs(31)))
        .expect(1)
        .mount(&s)
        .await;
    let e = a
        .update(&current(), &settings(json!({"vlan":30})))
        .await
        .unwrap_err();
    assert_eq!(e.delivery, Delivery::Unknown);
    assert_eq!(s.received_requests().await.unwrap().len(), 1);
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
