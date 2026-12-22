use crate::{
    client::{Client, failure},
    kinds,
};
use netman_core::{
    catalog::Verb,
    error::{Delivery, Error, Result, VendorError},
    model::{Kind, Resource, Settings, matches},
};
use reqwest::Method;
use serde_json::{Value, json};
use std::net::Ipv4Addr;

fn usage(key: &str) -> Error {
    Error::Usage(format!("invalid {key}"))
}

pub fn settings_from_inputs(verb: Verb, inputs: &Settings) -> Result<Settings> {
    let mut patch = Settings::new();
    for (input, key) in [
        ("name", "name"),
        ("vlan", "vlan"),
        ("subnet", "ip_subnet"),
        ("dhcp", "dhcpd_enabled"),
        ("dhcp_start", "dhcpd_start"),
        ("dhcp_stop", "dhcpd_stop"),
        ("enabled", "enabled"),
    ] {
        if let Some(value) = inputs.get(input) {
            patch.insert(key.into(), value.clone());
        }
    }
    if patch.contains_key("vlan") {
        patch.insert("vlan_enabled".into(), json!(true));
    }
    if let Some(settings) = inputs.get("settings") {
        for (key, value) in settings.as_object().ok_or_else(|| usage("settings"))? {
            if matches(kinds::schema(Kind::Networks).read_only, key)
                || (verb == Verb::Update && key == "purpose")
            {
                return Err(Error::Usage(format!("read-only setting {key}")));
            }
            if patch.contains_key(key) {
                return Err(Error::Usage(format!("duplicate setting {key}")));
            }
            patch.insert(key.clone(), value.clone());
        }
    }
    validate(&patch)?;
    if verb == Verb::Create {
        let purpose = if patch.contains_key("ip_subnet") {
            "corporate"
        } else {
            "vlan-only"
        };
        patch.entry("purpose").or_insert(json!(purpose));
        patch.entry("networkgroup").or_insert(json!("LAN"));
        if !allowed_purpose(&patch) {
            return Err(usage("purpose"));
        }
    }
    Ok(patch)
}

fn address(value: &Value, key: &str) -> Result<u32> {
    value
        .as_str()
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .map(u32::from)
        .ok_or_else(|| usage(key))
}

fn validate(patch: &Settings) -> Result<()> {
    if let Some(vlan) = patch.get("vlan")
        && !vlan.as_u64().is_some_and(|v| (2..=4094).contains(&v))
    {
        return Err(usage("vlan"));
    }
    let start = patch
        .get("dhcpd_start")
        .map(|v| address(v, "dhcp_start"))
        .transpose()?;
    let stop = patch
        .get("dhcpd_stop")
        .map(|v| address(v, "dhcp_stop"))
        .transpose()?;
    if let Some(subnet) = patch.get("ip_subnet") {
        let (gateway, prefix) = subnet
            .as_str()
            .and_then(|s| s.split_once('/'))
            .ok_or_else(|| usage("subnet"))?;
        let gateway = gateway
            .parse::<Ipv4Addr>()
            .map(u32::from)
            .map_err(|_| usage("subnet"))?;
        let prefix = prefix
            .parse::<u32>()
            .ok()
            .filter(|p| (1..=30).contains(p))
            .ok_or_else(|| usage("subnet"))?;
        let mask = u32::MAX << (32 - prefix);
        let network = gateway & mask;
        let broadcast = network | !mask;
        if gateway == network || gateway == broadcast {
            return Err(usage("subnet"));
        }
        for (addr, key) in [(start, "dhcp_start"), (stop, "dhcp_stop")] {
            if addr.is_some_and(|a| a <= network || a >= broadcast) {
                return Err(usage(key));
            }
        }
        if start.zip(stop).is_some_and(|(a, b)| a > b) {
            return Err(usage("dhcp_start exceeds dhcp_stop"));
        }
    }
    Ok(())
}

fn allowed_purpose(settings: &Settings) -> bool {
    matches!(
        settings.get("purpose").and_then(Value::as_str),
        Some("corporate" | "guest" | "vlan-only")
    )
}

pub fn editable(current: &Resource) -> std::result::Result<(), VendorError> {
    if !allowed_purpose(&current.settings) {
        return Err(failure(
            Delivery::Rejected,
            "network purpose is not editable",
        ));
    }
    for key in ["attr_no_delete", "attr_no_edit", "attr_hidden_id"] {
        if current
            .settings
            .get(key)
            .is_some_and(|v| !v.is_null() && v != &json!(false))
        {
            return Err(failure(
                Delivery::Rejected,
                format!("network is protected by {key}"),
            ));
        }
    }
    Ok(())
}

fn id<'a>(settings: &'a Settings, key: &str) -> std::result::Result<&'a str, VendorError> {
    settings
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| failure(Delivery::Rejected, format!("missing network {key}")))
}

pub async fn create(
    client: &Client,
    settings: &Settings,
) -> std::result::Result<String, VendorError> {
    if !allowed_purpose(settings) {
        return Err(failure(
            Delivery::Rejected,
            "network purpose is not editable",
        ));
    }
    let schema = kinds::schema(Kind::Networks);
    let body = Value::Object(
        settings
            .iter()
            .filter(|(k, _)| !matches(schema.read_only, k) && !matches(schema.volatile, k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    );
    let data = client
        .legacy(Method::POST, "rest/networkconf", Some(&body))
        .await?;
    data.first()
        .and_then(|v| v["external_id"].as_str().or_else(|| v["_id"].as_str()))
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .ok_or_else(|| failure(Delivery::Unknown, "missing created network ID"))
}

pub async fn update(
    client: &Client,
    current: &Resource,
    patch: &Settings,
) -> std::result::Result<(), VendorError> {
    editable(current)?;
    for key in patch.keys() {
        if matches(kinds::schema(Kind::Networks).read_only, key) || key == "purpose" {
            return Err(failure(
                Delivery::Rejected,
                format!("read-only setting {key}"),
            ));
        }
    }
    let endpoint = format!("rest/networkconf/{}", id(&current.settings, "_id")?);
    client
        .legacy(Method::PUT, &endpoint, Some(&Value::Object(patch.clone())))
        .await?;
    Ok(())
}
pub async fn delete(client: &Client, current: &Resource) -> std::result::Result<(), VendorError> {
    editable(current)?;
    let path = format!("networks/{}", id(&current.settings, "external_id")?);
    client.official(Method::DELETE, &path, None).await?;
    Ok(())
}
