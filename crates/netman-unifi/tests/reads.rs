use netman_core::{
    adapter::Adapter,
    catalog::find,
    config::ControllerConfig,
    engine::{ChangeOptions, Engine, Request},
    error::Delivery,
    model::{Kind, Resource},
    redact,
    store::{DbKey, Interface, Origin, Scope, Store},
};
use netman_unifi::UnifiAdapter;
use serde_json::{Value, json};
use std::sync::Arc;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{header, method, path, query_param},
};

const KEY: &str = "invented-api-key";
fn adapter(server: &MockServer, site: &str) -> UnifiAdapter {
    adapter_at(&server.uri(), site)
}
fn adapter_at(uri: &str, site: &str) -> UnifiAdapter {
    UnifiAdapter::connect(
        &ControllerConfig {
            vendor: "unifi".into(),
            url: uri.parse().unwrap(),
            site: site.into(),
            api_key_secret: "test-reference".into(),
            ca_file: None,
            tls_insecure: false,
        },
        KEY.into(),
    )
    .unwrap()
}
async fn response(server: &MockServer, endpoint: &str, body: Value) {
    Mock::given(method("GET"))
        .and(path(format!("/proxy/network/{endpoint}")))
        .and(header("X-API-KEY", KEY))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(server)
        .await;
}
async fn legacy(server: &MockServer, endpoint: &str, data: Value) {
    response(
        server,
        &format!("api/s/default/{endpoint}"),
        json!({"meta":{"rc":"ok"},"data":data}),
    )
    .await;
}
async fn sites(server: &MockServer) {
    response(
        server,
        "integration/v1/sites",
        json!({"data":[{"id":"site-1","internalReference":"default"}],"totalCount":1}),
    )
    .await;
}
#[tokio::test]
async fn every_request_carries_the_api_key() {
    let server = MockServer::start().await;
    let a = adapter(&server, "default");
    assert!(server.received_requests().await.unwrap().is_empty());
    sites(&server).await;
    response(
        &server,
        "integration/v1/info",
        json!({"applicationVersion":"11.1"}),
    )
    .await;
    legacy(
        &server,
        "rest/networkconf",
        json!([{"name":"lab","external_id":"n1","purpose":"corporate"}]),
    )
    .await;
    response(
        &server,
        "integration/v1/sites/site-1/networks/n1",
        json!({"id":"n1","name":"lab"}),
    )
    .await;
    assert_eq!(a.info().await.unwrap().version, "11.1");
    assert!(
        a.get(Kind::Networks, "n1")
            .await
            .unwrap()
            .unwrap()
            .official
            .is_some()
    );
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 4);
    assert!(
        requests
            .iter()
            .all(|r| r.headers.get("X-API-KEY").unwrap() == KEY)
    );
}
#[tokio::test]
async fn get_matches_id_only() {
    let s = MockServer::start().await;
    legacy(
        &s,
        "rest/networkconf",
        json!([{"_id":"n1","name":"lab","purpose":"corporate"}]),
    )
    .await;
    let a = adapter(&s, "default");
    assert!(a.get(Kind::Networks, "lab").await.unwrap().is_none());
    assert_eq!(a.get(Kind::Networks, "n1").await.unwrap().unwrap().id, "n1");
}

#[tokio::test]
async fn show_by_name_includes_official_details() {
    let s = MockServer::start().await;
    sites(&s).await;
    legacy(
        &s,
        "rest/networkconf",
        json!([{"external_id":"n1","name":"lab","purpose":"corporate"}]),
    )
    .await;
    let detail = json!({"id":"n1","name":"lab","enabled":true});
    response(
        &s,
        "integration/v1/sites/site-1/networks/n1",
        detail.clone(),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("test.db"), &DbKey::from_bytes([9; 32])).unwrap();
    let engine = Engine::new(
        Scope {
            controller: "test".into(),
            site: "default".into(),
        },
        Arc::new(adapter(&s, "default")),
        Arc::new(store),
    );
    let output = engine
        .execute(
            find("networks_show").unwrap(),
            Request {
                inputs: json!({"target":"lab"}).as_object().unwrap().clone(),
                options: ChangeOptions::default(),
                origin: Origin {
                    interface: Interface::Cli,
                    os_user: "tester".into(),
                    pid: 1,
                    client: None,
                    actor: None,
                    reason: None,
                },
            },
        )
        .await
        .unwrap();
    assert_eq!(output["id"], "n1");
    assert_eq!(output["official"], detail);
    // Name resolution must try ID, list candidates, and then read the ID.
    let requests = s.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.url.path() == "/proxy/network/api/s/default/rest/networkconf")
            .count(),
        3
    );
}

#[tokio::test]
async fn networks_exclude_wan_and_vpn() {
    let s = MockServer::start().await;
    let data: Vec<_> = ["wan", "corporate", "guest", "vlan-only", "remote-user-vpn"]
        .iter()
        .map(|p| json!({"_id":p,"name":p,"purpose":p}))
        .collect();
    legacy(&s, "rest/networkconf", json!(data)).await;
    let resources = adapter(&s, "default").list(Kind::Networks).await.unwrap();
    assert_eq!(
        resources.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        ["corporate", "guest", "vlan-only"]
    );
}
#[tokio::test]
async fn network_keeps_fields_unifly_does_not_model() {
    let s = MockServer::start().await;
    legacy(&s,"rest/networkconf",json!([{"_id":"n","name":"lab","purpose":"corporate","upnp_lan_enabled":true,"future_field":{"value":7}}])).await;
    let r = adapter(&s, "default")
        .list(Kind::Networks)
        .await
        .unwrap()
        .remove(0);
    assert_eq!(r.settings["upnp_lan_enabled"], true);
    assert_eq!(r.settings["future_field"], json!({"value":7}));
}
#[tokio::test]
async fn official_lists_follow_pages() {
    let s = MockServer::start().await;
    sites(&s).await;
    for (offset, count) in [(0, 200), (200, 1)] {
        let data: Vec<_> = (offset..offset + count)
            .map(|n| json!({"id":n.to_string(),"domain":format!("host{n}.invalid")}))
            .collect();
        Mock::given(method("GET"))
            .and(path(
                "/proxy/network/integration/v1/sites/site-1/dns/policies",
            ))
            .and(query_param("offset", offset.to_string()))
            .and(query_param("limit", "200"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"data":data,"totalCount":201})),
            )
            .expect(1)
            .mount(&s)
            .await;
    }
    let r = adapter(&s, "default").list(Kind::Dns).await.unwrap();
    assert_eq!(r.len(), 201);
    assert_eq!(r[200].id, "200");
}
#[tokio::test]
async fn unknown_site_lists_available_sites() {
    let s = MockServer::start().await;
    sites(&s).await;
    let e = adapter(&s, "missing").list(Kind::Dns).await.unwrap_err();
    assert!(e.message.contains("missing") && e.message.contains("default"));
}
#[tokio::test]
async fn legacy_rc_error_is_rejected() {
    let s = MockServer::start().await;
    response(
        &s,
        "api/s/default/stat/device",
        json!({"meta":{"rc":"error","msg":"api.err.Invalid"},"data":[{"secret":"raw-body"}]}),
    )
    .await;
    let e = adapter(&s, "default")
        .list(Kind::Devices)
        .await
        .unwrap_err();
    assert_eq!(e.delivery, Delivery::Rejected);
    assert!(e.message.contains("api.err.Invalid"));
    assert!(!e.message.contains("raw-body"));
}
#[tokio::test]
async fn bad_key_error_never_contains_the_key() {
    let s = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(401).set_body_string(format!("X-API-KEY: {KEY} raw-body")),
        )
        .mount(&s)
        .await;
    let e = adapter(&s, "default")
        .list(Kind::Devices)
        .await
        .unwrap_err();
    assert!(e.message.to_lowercase().contains("api key") && e.message.contains("refused"));
    assert!(
        !e.message.contains(KEY)
            && !e.message.contains("raw-body")
            && !e.message.contains("X-API-KEY")
    );
}
#[tokio::test]
async fn errors_map_to_delivery() {
    let s = MockServer::start().await;
    let a = adapter(&s, "default");
    for (status, delivery) in [(400, Delivery::Rejected), (502, Delivery::Unknown)] {
        s.reset().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(status).set_body_string("raw-body"))
            .mount(&s)
            .await;
        let e = a.list(Kind::Devices).await.unwrap_err();
        assert_eq!(e.delivery, delivery);
        assert!(!e.message.contains("raw-body"));
    }
    // Dropping a wiremock server returns it to its pool. An unused local
    // listener address guarantees a fresh connection attempt instead.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let uri = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let refused = adapter_at(&uri, "default");
    assert_eq!(
        refused.list(Kind::Devices).await.unwrap_err().delivery,
        Delivery::NotSent
    );
}
#[tokio::test]
async fn ports_join_overrides() {
    let s = MockServer::start().await;
    legacy(&s,"stat/device",json!([{"mac":"02:00:00:00:00:01","name":"lab-switch","port_table":[{"port_idx":1,"speed":1000},{"port_idx":2}],"port_overrides":[{"port_idx":1,"name":"uplink"}]}])).await;
    let r = adapter(&s, "default").list(Kind::Ports).await.unwrap();
    assert_eq!(r.len(), 2);
    assert_eq!(r[0].id, "02:00:00:00:00:01:1");
    assert_eq!(r[0].name, "lab-switch port 1");
    assert_eq!(
        r[0].settings["override"],
        json!({"port_idx":1,"name":"uplink"})
    );
    assert!(!r[1].settings.contains_key("override"));
}
#[tokio::test]
async fn wireless_and_vpn_keys_are_secret() {
    let s = MockServer::start().await;
    let a = adapter(&s, "default");
    let fields = [
        "x_passphrase",
        "x_wireguard_private_key",
        "passphrase",
        "password",
        "presharedKey",
        "privateKey",
        "sae_psk",
        "psk",
        "private_preshared_keys",
        "preshared_key",
        "private_key",
        "presharedKeys",
        "personalWifiPassword",
        "radius_secret",
        "shared_secret",
        "api_key",
        "totp_token",
        "preSharedKey",
        "shared_key",
        "dh_key",
        "token",
        "secret",
        "certificatePem",
        "certificate",
        "csrf_token",
        "ubic_2fa_token",
        "syslog_key",
        "guest_token",
        "example_key",
        "example_token",
        "example_secret",
        "example_password",
        "example_passphrase",
        "example_psk",
    ];
    let inner: serde_json::Map<_, _> = fields
        .iter()
        .map(|k| ((*k).into(), json!("invented-secret")))
        .collect();
    let visible = json!({"has_psk":true,"has_private_key":true,"has_preshared_key":false,"preshared_key_count":2,"presharedKeyNetworkIds":["network-1"],"public_key":"example-public","ipsec_key_exchange":"ikev2","key":"country-code","api_key_secret":"lab-reference","auth_header_secret":"another-reference","passphrase_autogenerated":true});
    let mut top = inner.clone();
    top.extend(visible.as_object().unwrap().clone());
    top.insert("nested".into(), json!([[inner, visible]]));
    let input = Value::Object(top);
    for &kind in Kind::ALL {
        let output = redact::settings(input.as_object().unwrap(), a.schema(kind));
        for key in fields {
            assert_eq!(output[key], redact::REDACTED, "{key}");
            assert_eq!(output["nested"][0][0][key], redact::REDACTED, "{key}");
        }
        assert_eq!(output["nested"][0][1], visible);
        for (key, value) in visible.as_object().unwrap() {
            assert_eq!(&output[key], value, "{key}");
        }
    }
}
#[tokio::test]
async fn volatile_patterns_preserve_settings() {
    let s = MockServer::start().await;
    let a = adapter(&s, "default");
    let input = json!({"nested":[{"rx_bytes":1,"tx_bytes":2,"uptime":3,"signal":4,"last_seen":5,"rx_rate":6,"tx_rate":7,"rate_limit":8,"speed":1000,"tx_power":9,"dhcp_lease":10,"network_id":"n"}]});
    for kind in [Kind::Devices, Kind::Ports, Kind::Clients] {
        let output = redact::without_volatile(input.as_object().unwrap(), a.schema(kind));
        assert_eq!(
            output["nested"][0],
            json!({"rate_limit":8,"speed":1000,"tx_power":9,"dhcp_lease":10,"network_id":"n"})
        );
    }
}

#[tokio::test]
async fn live_status_is_removed_at_every_depth() {
    let s = MockServer::start().await;
    let a = adapter(&s, "default");
    let devices = [
        "_uptime",
        "bytes",
        "bytes-d",
        "rx_bytes-d",
        "tx_bytes-d",
        "last_downtime_stats",
        "last_successful_config_application_time",
        "min_inform_interval_seconds",
        "next_interval",
        "num_sta",
        "pathmon",
        "radio_table_stats",
        "satisfaction",
        "speedtest-status",
        "stat",
        "sys_stats",
        "system-stats",
        "temperatures",
        "total_used_power",
        "uptime_stats",
        "mac_table",
        "mac_table_ipv6",
        "latency",
        "vap_table",
    ];
    let ports = [
        "mac_table_count",
        "poe_class",
        "poe_current",
        "poe_power",
        "poe_voltage",
        "port_delta",
        "rx_broadcast",
        "rx_multicast",
        "tx_broadcast",
        "tx_multicast",
        "rx_rate-max",
        "tx_rate-max",
        "sfp_rxpower",
        "sfp_txpower",
        "sfp_temperature",
        "sfp_voltage",
        "sfp_current",
        "satisfaction",
    ];
    let clients = [
        "_ipv6_addresses_reported_at_by_ap",
        "_last_reachable_by_ap",
        "_last_seen_by_ap",
        "_uptime_by_ap",
        "anomalies",
        "ccq",
        "idletime",
        "powersave_enabled",
        "satisfaction",
        "satisfaction_reason",
        "tx_retries",
        "wifi_tx_attempts",
        "wifi_tx_retries_percentage",
        "wired-rx_bytes",
        "wired-tx_bytes",
        "signal_dbm",
    ];
    let visible = json!({"poe_enable":true,"poe_mode":"auto","port_table":[{"port_idx":1}],
        "port_overrides":[{"port_idx":1}],"radio_table":[{"channel":6}],
        "value":1,"count":2,"total":3,"age":4,"max":5,"min":6});
    for (kind, fields) in [
        (Kind::Devices, devices.as_slice()),
        (Kind::Ports, ports.as_slice()),
        (Kind::Clients, clients.as_slice()),
    ] {
        let mut input = visible.as_object().unwrap().clone();
        for field in fields {
            input.insert((*field).into(), json!({"count":1}));
        }
        input.insert("nested".into(), json!([input.clone()]));
        let output = redact::without_volatile(&input, a.schema(kind));
        let mut expected = visible.as_object().unwrap().clone();
        expected.insert("nested".into(), json!([visible]));
        assert_eq!(output, expected, "{kind:?}");
    }
    // Device port_table is a settings container with volatile port members.
    let input = json!({"port_table":[{"poe_enable":true,"poe_voltage":1}],"uplink":{"latency":3,"speed":1000}});
    let output = redact::without_volatile(input.as_object().unwrap(), a.schema(Kind::Devices));
    assert_eq!(
        Value::Object(output),
        json!({"port_table":[{"poe_enable":true}],"uplink":{"speed":1000}})
    );
}

#[test]
fn resource_debug_hides_values() {
    let hidden = "example-value";
    let r = Resource {
        id: "test-id".into(),
        name: "test-name".into(),
        kind: Kind::Wifi,
        settings: json!({"password":hidden}).as_object().unwrap().clone(),
        official: Some(json!({"passphrase":hidden}).as_object().unwrap().clone()),
    };
    let debug = format!("{r:?}");
    assert!(debug.contains("test-id") && debug.contains("test-name") && debug.contains("Wifi"));
    assert!(!debug.contains(hidden));
    assert!(!debug.contains("settings") && !debug.contains("official"));
}
#[tokio::test]
async fn redirects_never_forward_key() {
    let s = MockServer::start().await;
    let target = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(302).insert_header(
            "Location",
            format!(
                "{}/redirect",
                target.uri().replace("127.0.0.1", "localhost")
            ),
        ))
        .mount(&s)
        .await;
    let error = adapter(&s, "default")
        .list(Kind::Devices)
        .await
        .unwrap_err();
    assert!(error.message.contains("302"));
    assert_eq!(s.received_requests().await.unwrap().len(), 1);
    assert!(target.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn malformed_records_fail_list_and_get() {
    let s = MockServer::start().await;
    let a = adapter(&s, "default");
    let marker = "example-value";
    for (kind, endpoint, record, field) in [
        (Kind::Devices, "stat/device", json!(marker), "object"),
        (Kind::Devices, "stat/device", json!({"name":marker}), "mac"),
        (Kind::Devices, "stat/device", json!({"mac":""}), "mac"),
        (
            Kind::Clients,
            "stat/sta",
            json!({"mac":17,"name":marker}),
            "mac",
        ),
        (
            Kind::Networks,
            "rest/networkconf",
            json!({"_id":"n1","name":marker}),
            "purpose",
        ),
        (
            Kind::Networks,
            "rest/networkconf",
            json!({"_id":"n1","purpose":17}),
            "purpose",
        ),
        (
            Kind::Networks,
            "rest/networkconf",
            json!({"purpose":"corporate","external_id":"","_id":17}),
            "external_id",
        ),
        (
            Kind::Reservations,
            "rest/user",
            json!({"mac":"02:00:00:00:00:01","use_fixedip":marker}),
            "use_fixedip",
        ),
        (
            Kind::Ports,
            "stat/device",
            json!({"mac":"02:00:00:00:00:01","port_table":marker}),
            "port_table",
        ),
        (
            Kind::Ports,
            "stat/device",
            json!({"mac":"02:00:00:00:00:01","port_overrides":marker}),
            "port_overrides",
        ),
        (
            Kind::Ports,
            "stat/device",
            json!({"mac":"02:00:00:00:00:01","port_table":[marker]}),
            "object",
        ),
        (
            Kind::Ports,
            "stat/device",
            json!({"mac":"02:00:00:00:00:01","port_table":[{"port_idx":marker}]}),
            "port_idx",
        ),
        (Kind::Ports, "stat/device", json!({"port_table":[]} ), "mac"),
    ] {
        s.reset().await;
        legacy(&s, endpoint, json!([record])).await;
        for error in [
            a.list(kind).await.unwrap_err(),
            a.get(kind, "absent").await.unwrap_err(),
        ] {
            assert_eq!(error.delivery, Delivery::Unknown);
            assert!(
                error.message.contains(kind.as_str()) && error.message.contains(field),
                "{}",
                error.message
            );
            assert!(!error.message.contains(marker));
        }
    }
}

#[tokio::test]
async fn intentional_exclusions_are_not_errors() {
    let s = MockServer::start().await;
    let a = adapter(&s, "default");
    legacy(
        &s,
        "rest/user",
        json!([
            {"mac":"02:00:00:00:00:01"},
            {"mac":"02:00:00:00:00:02","use_fixedip":false},
            {"mac":"02:00:00:00:00:03","use_fixedip":true}
        ]),
    )
    .await;
    legacy(
        &s,
        "stat/device",
        json!([
            {"mac":"02:00:00:00:00:04"},
            {"mac":"02:00:00:00:00:05","port_table":[{"name":"WAN"},{"port_idx":1}]}
        ]),
    )
    .await;
    let reservations = a.list(Kind::Reservations).await.unwrap();
    assert_eq!(reservations.len(), 1);
    assert_eq!(reservations[0].id, "02:00:00:00:00:03");
    let ports = a.list(Kind::Ports).await.unwrap();
    assert_eq!(ports.len(), 1);
    assert_eq!(ports[0].id, "02:00:00:00:00:05:1");
}

#[tokio::test]
async fn malformed_legacy_envelope_is_unknown() {
    let s = MockServer::start().await;
    let a = adapter(&s, "default");
    for value in [
        Value::Null,
        json!({"data":[]}),
        json!({"meta":{},"data":[]}),
        json!({"meta":{"rc":17},"data":[]}),
        json!({"meta":{"rc":"ok"},"data":null}),
    ] {
        s.reset().await;
        response(&s, "api/s/default/stat/device", value).await;
        assert_eq!(
            a.list(Kind::Devices).await.unwrap_err().delivery,
            Delivery::Unknown
        );
    }
}

#[tokio::test]
async fn official_pages_reject_repeated_ids() {
    let s = MockServer::start().await;
    sites(&s).await;
    let endpoint = "/proxy/network/integration/v1/sites/site-1/dns/policies";
    for offset in [0, 1] {
        Mock::given(method("GET"))
            .and(path(endpoint))
            .and(query_param("offset", offset.to_string()))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"data":[{"id":"example-id","domain":"host.invalid"}],"totalCount":2}),
            ))
            .expect(1)
            .mount(&s)
            .await;
    }
    let error = adapter(&s, "default").list(Kind::Dns).await.unwrap_err();
    assert_eq!(error.delivery, Delivery::Unknown);
    assert!(error.message.contains("duplicate") && !error.message.contains("example-id"));
}

#[tokio::test]
async fn official_detail_retry_and_fallback() {
    for status in [404, 422, 500, 502, 503, 504, 400, 401, 403, 429] {
        let s = MockServer::start().await;
        sites(&s).await;
        legacy(
            &s,
            "rest/networkconf",
            json!([{"_id":"n1","external_id":"ext","name":"lab","purpose":"corporate"}]),
        )
        .await;
        Mock::given(method("GET"))
            .and(path(
                "/proxy/network/integration/v1/sites/site-1/networks/ext",
            ))
            .respond_with(ResponseTemplate::new(status))
            .expect(if matches!(status, 400 | 401 | 403 | 429) {
                1
            } else {
                5
            })
            .mount(&s)
            .await;
        let result = adapter(&s, "default")
            .with_official_retry_delays([std::time::Duration::ZERO; 4])
            .get(Kind::Networks, "ext")
            .await;
        if status == 404 {
            let resource = result.unwrap().unwrap();
            assert_eq!(resource.id, "ext");
            assert_eq!(resource.name, "lab");
            assert!(resource.official.is_none());
        } else {
            assert!(
                result
                    .unwrap_err()
                    .message
                    .contains(&format!("HTTP {status}"))
            );
        }
        s.verify().await;
    }
}

#[tokio::test]
async fn official_list_retries_each_page_and_preserves_first_error() {
    for status in [404, 422, 500, 502, 503, 504, 400, 401, 403, 429] {
        let s = MockServer::start().await;
        sites(&s).await;
        let endpoint = "/proxy/network/integration/v1/sites/site-1/dns/policies";
        Mock::given(method("GET"))
            .and(path(endpoint))
            .and(query_param("offset", "0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"data":[{"id":"first","domain":"host.invalid"}],"totalCount":2}),
            ))
            .expect(1)
            .mount(&s)
            .await;
        let retries = matches!(status, 422 | 500 | 502 | 503 | 504);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        Mock::given(method("GET"))
            .and(path(endpoint))
            .and(query_param("offset", "1"))
            .respond_with(move |_: &wiremock::Request| {
                let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                ResponseTemplate::new(if n == 0 { status } else { 503 })
            })
            .expect(if retries { 5 } else { 1 })
            .mount(&s)
            .await;
        let error = adapter(&s, "default")
            .with_official_retry_delays([std::time::Duration::ZERO; 4])
            .list(Kind::Dns)
            .await
            .unwrap_err();
        assert!(error.message.starts_with(&format!("HTTP {status}")));
        s.verify().await;
    }
}

#[tokio::test]
async fn official_detail_does_not_retry_timeout() {
    let s = MockServer::start().await;
    sites(&s).await;
    legacy(
        &s,
        "rest/networkconf",
        json!([{"_id":"n1","external_id":"ext","name":"lab","purpose":"corporate"}]),
    )
    .await;
    Mock::given(method("GET"))
        .and(path(
            "/proxy/network/integration/v1/sites/site-1/networks/ext",
        ))
        .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(2)))
        .expect(1)
        .mount(&s)
        .await;
    let adapter = UnifiAdapter::connect_with_timeout(
        &ControllerConfig {
            vendor: "unifi".into(),
            url: s.uri().parse().unwrap(),
            site: "default".into(),
            api_key_secret: "test-reference".into(),
            ca_file: None,
            tls_insecure: false,
        },
        KEY.into(),
        std::time::Duration::from_millis(500),
    )
    .unwrap()
    .with_official_retry_delays([std::time::Duration::ZERO; 4]);
    let error = adapter.get(Kind::Networks, "ext").await.unwrap_err();
    assert!(error.message.contains("timed out"));
    s.verify().await;
}
