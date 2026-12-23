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
        {"_id":"default","name":"Default","purpose":"corporate","ip_subnet":"192.0.2.1/24","attr_hidden_id":"default","attr_no_delete":true},
        {"_id":"guest","name":"Guest","purpose":"guest","ip_subnet":"203.0.113.1/24","vlan":"30"}
    ])
}
fn devices(looped: bool) -> Value {
    json!([
        {"mac":"02:00:00:00:00:01","name":"Hall AP","type":"uap","ip":"198.51.100.3","uplink":{"uplink_mac":"02:00:00:00:00:02"}},
        {"mac":"02:00:00:00:00:02","name":"Core","type":"usw","ip":"192.0.2.4","uplink":{"uplink_mac":"02:00:00:00:00:03"}},
        {"mac":"02:00:00:00:00:03","name":"Gateway","type":"udm","ip":"10.200.1.2","lan_ip":"192.0.2.1","connect_request_ip":"127.0.0.2","uplink":if looped {json!({"uplink_mac":"02:00:00:00:00:01"})} else {json!({})}},
        {"mac":"02:00:00:00:00:04","name":"Offline switch","type":"usw","state":0,"ip":"192.0.2.9"},
        {"mac":"02:00:00:00:00:05","name":"Spare AP","type":"uap","ip":"192.0.2.10","uplink":{"uplink_mac":"02:00:00:00:00:02"}}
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
        check(&a, "default", Action::Update, json!({"enabled":false})).await,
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
    assert_eq!(
        check(&a, "guest", Action::Update, json!({"enabled":false})).await,
        GuardFinding::Safe
    );
    let requests = s.received_requests().await.unwrap();
    assert_eq!(requests.len(), 6);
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
        check(&a, "default", Action::Update, json!({"enabled":false})),
    )
    .await
    .unwrap();
    risky(result, "Default", "Core");
}

#[tokio::test]
async fn ipv6_client_and_console_are_protected() {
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
    let url = s.uri().parse().unwrap();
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
    assert!(matches!(
        check(&a, "default", Action::Update, json!({"enabled":false})).await,
        GuardFinding::Risky(_)
    ));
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

async fn override_rows(s: &MockServer, endpoint: &str, data: Value) {
    Mock::given(method("GET"))
        .and(path(format!("/proxy/network/api/s/default/{endpoint}")))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"meta":{"rc":"ok"},"data":data})),
        )
        .with_priority(1)
        .mount(s)
        .await;
}

#[tokio::test]
async fn missing_or_malformed_starting_mac_is_risky() {
    for fields in [
        json!({}),
        json!({"ap_mac":42}),
        json!({"sw_mac":""}),
        json!({"sw_mac":"  "}),
    ] {
        let (s, a) = setup(true, false).await;
        let mut client = json!({"ip":"198.51.100.50","network_id":"users"});
        client
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        override_rows(&s, "stat/sta", json!([client])).await;
        risky(
            check(&a, "guest", Action::Delete, json!({})).await,
            "Guest",
            "uplink",
        );
    }
}

#[tokio::test]
async fn missing_device_and_non_gateway_end_are_risky() {
    for rows in [
        json!([]),
        json!([{"mac":"02:00:00:00:00:01","type":"uap","ip":"198.51.100.3"},{"mac":"02:00:00:00:00:02","type":"usw","ip":"192.0.2.4"}]),
        json!([{"mac":"02:00:00:00:00:01","type":"uap","ip":"bad","uplink":{"uplink_mac":"02:00:00:00:00:02"}},{"mac":"02:00:00:00:00:02","type":"udm","ip":"192.0.2.4"}]),
    ] {
        let (s, a) = setup(true, false).await;
        override_rows(&s, "stat/device", rows).await;
        risky(
            check(&a, "guest", Action::Delete, json!({})).await,
            "Guest",
            "uplink",
        );
    }
}

#[tokio::test]
async fn malformed_station_address_is_risky() {
    let (s, a) = setup(true, false).await;
    override_rows(&s, "stat/sta", json!([{"ip":"bad","network_id":"users"}])).await;
    risky(
        check(&a, "guest", Action::Delete, json!({})).await,
        "Guest",
        "client",
    );
}

#[tokio::test]
async fn malformed_existing_conflict_data_is_risky() {
    for (field, bad, patch) in [
        (
            "ip_subnet",
            json!("bad"),
            json!({"ip_subnet":"10.99.1.1/24"}),
        ),
        ("vlan", json!("bad"), json!({"vlan":99})),
    ] {
        let (s, a) = setup(true, false).await;
        let mut rows = networks();
        rows[0][field] = bad;
        override_rows(&s, "rest/networkconf", rows).await;
        risky(check(&a, "", Action::Create, patch).await, "Users", field);
    }
}

#[tokio::test]
async fn malformed_patch_is_risky() {
    let (_s, a) = setup(true, false).await;
    for (field, patch) in [
        ("ip_subnet", json!({"ip_subnet":"bad"})),
        ("vlan", json!({"vlan":"bad"})),
    ] {
        risky(check(&a, "", Action::Create, patch).await, "network", field);
    }
}

#[tokio::test]
async fn update_checks_conflicts_excluding_itself() {
    let (_s, a) = setup(true, false).await;
    risky(
        check(&a, "guest", Action::Update, json!({"vlan":10})).await,
        "Users",
        "VLAN",
    );
    risky(
        check(
            &a,
            "guest",
            Action::Update,
            json!({"ip_subnet":"198.51.100.129/25"}),
        )
        .await,
        "Users",
        "subnet",
    );
    assert_eq!(
        check(
            &a,
            "guest",
            Action::Update,
            json!({"vlan":30,"ip_subnet":"203.0.113.1/24"})
        )
        .await,
        GuardFinding::Safe
    );
}

#[tokio::test]
async fn create_read_failure_has_a_clear_reason() {
    let (s, a) = setup(true, false).await;
    s.reset().await;
    assert_eq!(
        check(&a, "", Action::Create, json!({"vlan":99})).await,
        GuardFinding::Risky(vec![
            "The new network may affect the connection because the network list could not be read."
                .into()
        ])
    );
}

#[tokio::test]
async fn network_names_are_cleaned_and_bounded() {
    let (s, a) = setup(true, false).await;
    let mut rows = networks();
    rows[0]["name"] = json!(format!(
        "A\u{061c}\u{200b}\u{feff}\x1b[31m\n{}",
        "B".repeat(150)
    ));
    override_rows(&s, "rest/networkconf", rows).await;
    let result = check(&a, "", Action::Create, json!({"vlan":10})).await;
    assert_eq!(
        result,
        GuardFinding::Risky(vec![format!(
            "Network A{} already uses this VLAN.",
            "B".repeat(99)
        )])
    );
}

#[tokio::test]
async fn protected_network_cannot_be_renamed() {
    let (s, a) = setup(true, false).await;
    let current = Resource {
        kind: Kind::Networks,
        id: "protected".into(),
        name: "Protected".into(),
        settings: json!({"_id":"protected","purpose":"corporate","attr_no_edit":true})
            .as_object()
            .unwrap()
            .clone(),
        official: None,
    };
    let result = a
        .guard(&Planned {
            action: Action::Update,
            kind: Kind::Networks,
            current: Some(&current),
            patch: json!({"name":"New"}).as_object().unwrap(),
        })
        .await;
    assert!(
        matches!(result,Ok(GuardFinding::Protected(reason)) if reason.contains("attr_no_edit"))
    );
    assert!(s.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn gateway_alternative_addresses_protect_all_matching_networks() {
    let (s, a) = setup(true, false).await;
    let mut rows = devices(false);
    rows[2]["connect_request_ip"] = json!("203.0.113.12");
    override_rows(&s, "stat/device", rows).await;
    risky(
        check(&a, "guest", Action::Delete, json!({})).await,
        "Guest",
        "Gateway",
    );
    risky(
        check(&a, "default", Action::Update, json!({"enabled":false})).await,
        "Default",
        "Core",
    );
}

#[tokio::test]
async fn gateway_markers_allow_complete_path() {
    for marker in [
        json!({"type":"ugw"}),
        json!({"type":"uxg"}),
        json!({"is_gateway":true}),
        json!({"lan_ip":"127.0.0.1"}),
    ] {
        let (s, a) = setup(true, false).await;
        let mut rows = devices(false);
        let gateway = rows[2].as_object_mut().unwrap();
        gateway.remove("type");
        gateway.extend(marker.as_object().unwrap().clone());
        override_rows(&s, "stat/device", rows).await;
        assert_eq!(
            check(&a, "guest", Action::Delete, json!({})).await,
            GuardFinding::Safe
        );
    }
}

#[tokio::test]
async fn create_on_unlisted_local_path() {
    let (_s, a) = setup(true, false).await;
    let a = a.with_local_ip("10.8.0.5".parse().unwrap());
    assert!(matches!(
        check(&a, "", Action::Create, json!({"ip_subnet":"10.8.0.1/24"})).await,
        GuardFinding::Risky(_)
    ));
    assert!(matches!(
        check(&a, "", Action::Create, json!({"ip_subnet":"10.9.0.1/24"})).await,
        GuardFinding::PathUnknown(_)
    ));
}

#[tokio::test]
async fn unusual_vlan_enablement_and_networkgroup_are_risky() {
    let (_s, a) = setup(true, false).await;
    for patch in [json!({"vlan_enabled":false}), json!({"networkgroup":"WAN"})] {
        for action in [Action::Create, Action::Update] {
            assert!(matches!(
                check(&a, "guest", action, patch.clone()).await,
                GuardFinding::Risky(_)
            ));
        }
    }
}
