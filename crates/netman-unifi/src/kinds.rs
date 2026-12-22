use netman_core::model::{Kind, KindSchema, Resource, Settings};
use serde_json::Value;

const BASE: KindSchema = KindSchema {
    read_only: &["_id", "id", "external_id", "site_id", "metadata", "attr_*"],
    secret: &[
        "x_*",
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
    ],
    volatile: &[],
    harmless: &[],
};
const LIVE: KindSchema = KindSchema {
    volatile: &[
        "rx_bytes",
        "tx_bytes",
        "rx_packets",
        "tx_packets",
        "rx_errors",
        "tx_errors",
        "rx_dropped",
        "tx_dropped",
        "rx_rate",
        "tx_rate",
        "rx_bytes-r",
        "tx_bytes-r",
        "uptime",
        "signal",
        "rssi",
        "last_seen",
        "last_seen_at",
        "bytes-r",
    ],
    ..BASE
};

pub fn schema(kind: Kind) -> &'static KindSchema {
    match kind {
        Kind::Devices | Kind::Ports | Kind::Clients => &LIVE,
        _ => &BASE,
    }
}

pub fn endpoint(kind: Kind) -> (&'static str, bool) {
    match kind {
        Kind::Devices | Kind::Ports => ("stat/device", false),
        Kind::Clients => ("stat/sta", false),
        Kind::Networks => ("rest/networkconf", false),
        Kind::Wifi => ("rest/wlanconf", false),
        Kind::Reservations => ("rest/user", false),
        Kind::PortForwards => ("rest/portforward", false),
        Kind::Dns => ("dns/policies", true),
        Kind::FirewallPolicies => ("firewall/policies", true),
        Kind::FirewallZones => ("firewall/zones", true),
        Kind::AclRules => ("acl-rules", true),
    }
}

fn field<'a>(value: &'a Settings, names: &[&str]) -> Option<&'a str> {
    names
        .iter()
        .find_map(|name| value.get(*name)?.as_str().filter(|s| !s.is_empty()))
}

fn resource(kind: Kind, settings: Settings) -> Option<Resource> {
    if kind == Kind::Networks
        && !matches!(
            field(&settings, &["purpose"]),
            Some("corporate" | "guest" | "vlan-only")
        )
    {
        return None;
    }
    if kind == Kind::Reservations && settings.get("use_fixedip") != Some(&Value::Bool(true)) {
        return None;
    }
    let (ids, names): (&[&str], &[&str]) = match kind {
        Kind::Devices => (&["mac"], &["name", "model"]),
        Kind::Clients | Kind::Reservations => (&["mac"], &["name", "hostname", "mac"]),
        Kind::Networks | Kind::Wifi => (&["external_id", "_id"], &["name"]),
        Kind::PortForwards => (&["_id"], &["name"]),
        Kind::Dns => (&["id"], &["domain"]),
        _ => (&["id"], &["name"]),
    };
    let id = field(&settings, ids)?.to_owned();
    let name = field(&settings, names).unwrap_or(&id).to_owned();
    Some(Resource {
        kind,
        id,
        name,
        settings,
        official: None,
    })
}

fn ports(device: &Settings) -> Vec<Resource> {
    let Some(mac) = field(device, &["mac"]) else {
        return Vec::new();
    };
    let name = field(device, &["name", "model"]).unwrap_or(mac);
    let Some(table) = device.get("port_table").and_then(Value::as_array) else {
        return Vec::new();
    };
    table
        .iter()
        .filter_map(|entry| {
            let mut settings = entry.as_object()?.clone();
            let idx = settings.get("port_idx")?.as_u64()?;
            if let Some(entry) = device
                .get("port_overrides")
                .and_then(Value::as_array)
                .and_then(|overrides| {
                    overrides
                        .iter()
                        .find(|entry| entry["port_idx"].as_u64() == Some(idx))
                })
            {
                settings.insert("override".into(), entry.clone());
            }
            Some(Resource {
                kind: Kind::Ports,
                id: format!("{mac}:{idx}"),
                name: format!("{name} port {idx}"),
                settings,
                official: None,
            })
        })
        .collect()
}

pub fn resources(kind: Kind, data: Vec<Value>) -> Vec<Resource> {
    if kind == Kind::Ports {
        data.iter()
            .filter_map(Value::as_object)
            .flat_map(ports)
            .collect()
    } else {
        data.into_iter()
            .filter_map(|value| resource(kind, value.as_object()?.clone()))
            .collect()
    }
}

pub fn official_detail(resource: &Resource) -> Option<String> {
    let endpoint = match resource.kind {
        Kind::Networks => "networks",
        Kind::Wifi => "wifi/broadcasts",
        _ => return None,
    };
    let id = field(&resource.settings, &["external_id"])?;
    Some(format!("{endpoint}/{id}"))
}
