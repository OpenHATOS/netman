use crate::client::failure;
use netman_core::{
    error::{Delivery, VendorError},
    model::{Kind, KindSchema, Resource, Settings},
};
use serde_json::Value;

const BASE: KindSchema = KindSchema {
    read_only: &[
        "_id",
        "id",
        "external_id",
        "legacy_id",
        "site_id",
        "metadata",
        "attr_*",
    ],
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
        "*_key",
        "*_token",
        "*_secret",
        "*_password",
        "*_passphrase",
        "*_psk",
        "!api_key_secret",
        "!auth_header_secret",
        "!public_key",
        "!has_psk",
        "!has_private_key",
        "!has_preshared_key",
    ],
    volatile: &[],
    harmless: &[],
};
macro_rules! live_schema {
    ($($extra:literal),* $(,)?) => {
        KindSchema {
            volatile: &[
                "rx_bytes", "tx_bytes", "rx_packets", "tx_packets",
                "rx_errors", "tx_errors", "rx_dropped", "tx_dropped",
                "rx_rate", "tx_rate", "rx_bytes-r", "tx_bytes-r",
                "uptime", "signal", "rssi", "last_seen", "last_seen_at", "bytes-r",
                $($extra),*
            ],
            ..BASE
        }
    };
}

// A device's port_table contains the same status fields as a standalone port.
macro_rules! port_schema {
    ($($extra:literal),* $(,)?) => {
        live_schema!(
            "mac_table_count", "poe_class", "poe_current", "poe_power", "poe_voltage",
            "port_delta", "rx_broadcast", "rx_multicast", "tx_broadcast", "tx_multicast",
            "rx_rate-max", "tx_rate-max", "sfp_rxpower", "sfp_txpower",
            "sfp_temperature", "sfp_voltage", "sfp_current", "satisfaction",
            $($extra),*
        )
    };
}
const PORTS: KindSchema = port_schema!();
const DEVICES: KindSchema = port_schema!(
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
);
const CLIENTS: KindSchema = live_schema!(
    "_ipv6_addresses_reported_at_by_*",
    "_last_reachable_by_*",
    "_last_seen_by_*",
    "_uptime_by_*",
    "anomalies",
    "ccq",
    "idletime",
    "powersave_enabled",
    "satisfaction*",
    "tx_retries",
    "wifi_tx_attempts",
    "wifi_tx_retries_percentage",
    "wired-rx_*",
    "wired-tx_*",
    "signal_dbm",
);

pub fn schema(kind: Kind) -> &'static KindSchema {
    match kind {
        Kind::Devices => &DEVICES,
        Kind::Ports => &PORTS,
        Kind::Clients => &CLIENTS,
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
        .find_map(|name| value.get(*name)?.as_str().filter(|s| !s.trim().is_empty()))
}

fn malformed(kind: Kind, field: &str) -> VendorError {
    failure(
        Delivery::Unknown,
        format!(
            "malformed {} record: missing or invalid {field}",
            kind.as_str()
        ),
    )
}

fn resource(kind: Kind, settings: Settings) -> Result<Option<Resource>, VendorError> {
    let (ids, names): (&[&str], &[&str]) = match kind {
        Kind::Devices => (&["mac"], &["name", "model"]),
        Kind::Clients | Kind::Reservations => (&["mac"], &["name", "hostname", "mac"]),
        Kind::Networks | Kind::Wifi => (&["external_id", "_id"], &["name"]),
        Kind::PortForwards => (&["_id"], &["name"]),
        Kind::Dns => (&["id"], &["domain"]),
        _ => (&["id"], &["name"]),
    };
    let id = field(&settings, ids)
        .ok_or_else(|| malformed(kind, &ids.join(" or ")))?
        .to_owned();
    if kind == Kind::Networks {
        let purpose = settings
            .get("purpose")
            .and_then(Value::as_str)
            .ok_or_else(|| malformed(kind, "purpose"))?;
        if !matches!(purpose, "corporate" | "guest" | "vlan-only") {
            return Ok(None);
        }
    }
    if kind == Kind::Reservations {
        match settings.get("use_fixedip") {
            None | Some(Value::Bool(false)) => return Ok(None),
            Some(Value::Bool(true)) => {}
            Some(_) => return Err(malformed(kind, "use_fixedip")),
        }
    }
    if kind == Kind::Devices {
        optional_array(kind, &settings, "port_table")?;
        optional_array(kind, &settings, "port_overrides")?;
    }
    let name = field(&settings, names).unwrap_or(&id).to_owned();
    Ok(Some(Resource {
        kind,
        id,
        name,
        settings,
        official: None,
    }))
}

fn optional_array<'a>(
    kind: Kind,
    settings: &'a Settings,
    key: &str,
) -> Result<&'a [Value], VendorError> {
    match settings.get(key) {
        None => Ok(&[]),
        Some(Value::Array(items)) => Ok(items),
        Some(_) => Err(malformed(kind, key)),
    }
}

fn indexed_ports<'a>(
    entries: &'a [Value],
    field: &str,
) -> Result<Vec<(u64, &'a Settings)>, VendorError> {
    let mut indexed = Vec::new();
    for entry in entries {
        let settings = entry
            .as_object()
            .ok_or_else(|| malformed(Kind::Ports, &format!("{field} entry object")))?;
        // Some gateways list WAN interfaces without a switch port index.
        let Some(idx) = settings.get("port_idx") else {
            continue;
        };
        let idx = idx
            .as_u64()
            .ok_or_else(|| malformed(Kind::Ports, "port_idx"))?;
        indexed.push((idx, settings));
    }
    Ok(indexed)
}

fn ports(device: &Settings) -> Result<Vec<Resource>, VendorError> {
    let kind = Kind::Ports;
    let mac = field(device, &["mac"]).ok_or_else(|| malformed(kind, "mac"))?;
    let name = field(device, &["name", "model"]).unwrap_or(mac);
    let table = indexed_ports(optional_array(kind, device, "port_table")?, "port_table")?;
    let overrides = indexed_ports(
        optional_array(kind, device, "port_overrides")?,
        "port_overrides",
    )?;
    Ok(table
        .into_iter()
        .map(|(idx, entry)| {
            let mut settings = entry.clone();
            if let Some((_, entry)) = overrides.iter().find(|(port_idx, _)| *port_idx == idx) {
                settings.insert("override".into(), Value::Object((*entry).clone()));
            }
            Resource {
                kind,
                id: format!("{mac}:{idx}"),
                name: format!("{name} port {idx}"),
                settings,
                official: None,
            }
        })
        .collect())
}

pub fn resources(kind: Kind, data: Vec<Value>) -> Result<Vec<Resource>, VendorError> {
    let mut resources = Vec::new();
    for value in data {
        let Value::Object(settings) = value else {
            return Err(malformed(kind, "object"));
        };
        if kind == Kind::Ports {
            resources.extend(ports(&settings)?);
        } else if let Some(resource) = resource(kind, settings)? {
            resources.push(resource);
        }
    }
    Ok(resources)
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
