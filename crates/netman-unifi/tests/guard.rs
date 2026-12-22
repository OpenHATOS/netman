use netman_core::{
    adapter::{Adapter, GuardFinding, Planned},
    config::ControllerConfig,
    model::{Kind, Resource},
    store::Action,
};
use netman_unifi::UnifiAdapter;
use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

fn networks() -> Value {
    json!([
        {"_id":"users","name":"Users","purpose":"corporate","ip_subnet":"198.51.100.1/24","vlan":10},
        {"_id":"console","name":"Console","purpose":"corporate","ip_subnet":"127.0.0.1/24","vlan":20},
        {"_id":"default","name":"Default","purpose":"corporate","ip_subnet":"192.0.2.1/24","vlan":1},
        {"_id":"guest","name":"Guest","purpose":"guest","ip_subnet":"203.0.113.1/24","vlan":30}
    ])
}
fn devices(looped: bool) -> Value {
    json!([
        {"mac":"02:00:00:00:00:01","name":"Hall AP","type":"uap","ip":"198.51.100.3","uplink":{"uplink_mac":"02:00:00:00:00:02"}},
        {"mac":"02:00:00:00:00:02","name":"Edge","type":"usw","ip":"198.51.100.4","uplink":{"uplink_mac":"02:00:00:00:00:03"}},
        {"mac":"02:00:00:00:00:03","name":"Core","type":"usw","ip":"192.0.2.5","uplink":if looped {json!({"uplink_mac":"02:00:00:00:00:01"})} else {json!({})}}
    ])
}
async fn setup(client: bool, looped: bool) -> (MockServer, UnifiAdapter) {
    let server = MockServer::start().await;
    for (endpoint, data) in [
        ("rest/networkconf", networks()),
        (
            "stat/sta",
            if client {
                json!([{"ip":"198.51.100.50","network_id":"users","ap_mac":"02:00:00:00:00:01","sw_mac":"02:00:00:00:00:02"}])
            } else {
                json!([])
            },
        ),
        ("stat/device", devices(looped)),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/proxy/network/api/s/default/{endpoint}")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"meta":{"rc":"ok"},"data":data})),
            )
            .mount(&server)
            .await;
    }
    let adapter = UnifiAdapter::connect(
        &ControllerConfig {
            vendor: "unifi".into(),
            url: server.uri().parse().unwrap(),
            site: "default".into(),
            api_key_secret: "reference".into(),
            ca_file: None,
            tls_insecure: false,
        },
        "invented-value".into(),
    )
    .unwrap()
    .with_local_ip("198.51.100.50".parse().unwrap());
    (server, adapter)
}
async fn check(adapter: &UnifiAdapter, id: &str, action: Action, patch: Value) -> GuardFinding {
    let current = networks()
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["_id"] == id)
        .map(|n| Resource {
            kind: Kind::Networks,
            id: id.into(),
            name: n["name"].as_str().unwrap().into(),
            settings: n.as_object().unwrap().clone(),
            official: None,
        });
    adapter
        .guard(&Planned {
            action,
            kind: Kind::Networks,
            current: current.as_ref(),
            patch: patch.as_object().unwrap(),
        })
        .await
        .unwrap()
}
fn risky(result: GuardFinding, name: &str, why: &str) {
    let GuardFinding::Risky(reasons) = result else {
        panic!("expected Risky, got {result:?}")
    };
    assert!(
        reasons.iter().any(|r| r.contains(name) && r.contains(why)),
        "{reasons:?}"
    );
}
#[tokio::test]
async fn own_network_is_risky() {
    let (_s, a) = setup(true, false).await;
    for (action, patch) in [
        (Action::Update, json!({"vlan":99})),
        (Action::Update, json!({"ip_subnet":"198.51.100.129/25"})),
        (Action::Update, json!({"dhcpd_enabled":false})),
        (Action::Update, json!({"enabled":false})),
        (Action::Update, json!({"firewall_zone_id":"other"})),
        (Action::Delete, json!({})),
    ] {
        risky(
            check(&a, "users", action, patch).await,
            "Users",
            "this computer",
        );
    }
}
#[tokio::test]
async fn controller_network_is_risky() {
    let (_s, a) = setup(false, false).await;
    risky(
        check(&a, "console", Action::Delete, json!({})).await,
        "Console",
        "console",
    );
}
#[tokio::test]
async fn network_holding_an_uplink_switch_is_risky() {
    let (_s, a) = setup(true, false).await;
    risky(
        check(&a, "default", Action::Delete, json!({})).await,
        "Default",
        "Core",
    );
}
#[tokio::test]
async fn unrelated_network_is_safe() {
    let (s, a) = setup(true, false).await;
    assert_eq!(
        check(&a, "guest", Action::Delete, json!({})).await,
        GuardFinding::Safe
    );
    let requests = s.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3);
    assert!(requests.iter().all(|r| r.method.as_str() == "GET"));
}
#[tokio::test]
async fn renaming_own_network_is_safe() {
    let (_s, a) = setup(true, false).await;
    assert_eq!(
        check(&a, "users", Action::Update, json!({"name":"New"})).await,
        GuardFinding::Safe
    );
}
#[tokio::test]
async fn mixed_harmless_and_risky_patch_is_risky() {
    let (_s, a) = setup(true, false).await;
    risky(
        check(
            &a,
            "users",
            Action::Update,
            json!({"name":"New","dhcpd_enabled":false}),
        )
        .await,
        "Users",
        "this computer",
    );
}
#[tokio::test]
async fn creating_a_network_is_safe() {
    let (_s, a) = setup(true, false).await;
    assert_eq!(
        check(
            &a,
            "",
            Action::Create,
            json!({"vlan":99,"ip_subnet":"10.99.1.1/24"})
        )
        .await,
        GuardFinding::Safe
    );
}
#[tokio::test]
async fn creating_conflicting_network_is_risky() {
    let (_s, a) = setup(true, false).await;
    risky(
        check(
            &a,
            "",
            Action::Create,
            json!({"vlan":99,"ip_subnet":"192.0.2.129/25"}),
        )
        .await,
        "Default",
        "subnet",
    );
    risky(
        check(&a, "", Action::Create, json!({"vlan":30})).await,
        "Guest",
        "VLAN",
    );
}
#[tokio::test]
async fn missing_client_entry_is_risky() {
    let (_s, a) = setup(false, false).await;
    risky(
        check(&a, "users", Action::Delete, json!({})).await,
        "Users",
        "client",
    );
}
#[tokio::test]
async fn uplink_loop_terminates() {
    let (_s, a) = setup(true, true).await;
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        check(&a, "default", Action::Delete, json!({})),
    )
    .await
    .unwrap();
    risky(result, "Default", "Core");
}

#[tokio::test]
async fn ipv6_client_and_hostname_console_are_protected() {
    let (s, _) = setup(true, false).await;
    s.reset().await;
    let rows = json!([
        {"_id":"users","name":"Users","ip_subnet":"2001:db8:1::1/64"},
        {"_id":"console","name":"Console","ip_subnet":"127.0.0.1/24"},
        {"_id":"default","name":"Default","ip_subnet":"::1/128"}
    ]);
    for (endpoint, data) in [
        ("rest/networkconf", rows),
        (
            "stat/sta",
            json!([{"ip":"2001:db8:1::50","network_id":"users"}]),
        ),
        ("stat/device", json!([])),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/proxy/network/api/s/default/{endpoint}")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"meta":{"rc":"ok"},"data":data})),
            )
            .mount(&s)
            .await;
    }
    let mut url: reqwest::Url = s.uri().parse().unwrap();
    url.set_host(Some("localhost")).unwrap();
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
    .unwrap()
    .with_local_ip("2001:db8:1::50".parse().unwrap());
    risky(
        check(&a, "users", Action::Delete, json!({})).await,
        "Users",
        "this computer",
    );
    risky(
        check(&a, "console", Action::Delete, json!({})).await,
        "Console",
        "console",
    );
}

#[tokio::test]
async fn failed_read_is_risky() {
    let (s, a) = setup(true, false).await;
    s.reset().await;
    risky(
        check(&a, "guest", Action::Delete, json!({})).await,
        "Guest",
        "network list",
    );
}
