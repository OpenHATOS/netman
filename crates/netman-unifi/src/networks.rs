use crate::{
    client::{Client, netman_error},
    kinds,
};
use netman_core::{
    catalog::Verb,
    error::{Delivery, Error, Result, VendorError},
    model::{Kind, Resource, Settings, matches},
    store::Action,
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
    if let Some(settings) = inputs.get("settings") {
        for (key, value) in settings.as_object().ok_or_else(|| usage("settings"))? {
            if let Some(vendor_key) = match key.as_str() {
                "subnet" => Some("ip_subnet"),
                "dhcp" => Some("dhcpd_enabled"),
                "dhcp_start" => Some("dhcpd_start"),
                "dhcp_stop" => Some("dhcpd_stop"),
                _ => None,
            } {
                return Err(Error::Usage(format!(
                    "setting {key} must use vendor key {vendor_key}"
                )));
            }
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
    if patch.contains_key("vlan") {
        patch.entry("vlan_enabled").or_insert(json!(true));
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
    }
    if start.zip(stop).is_some_and(|(a, b)| a > b) {
        return Err(usage("dhcp_start exceeds dhcp_stop"));
    }
    Ok(())
}

pub fn validate_update(current: &Resource, patch: &Settings) -> Result<()> {
    // User input is validated separately; undo may restore an unset value.
    let present = patch
        .iter()
        .filter(|(_, value)| !value.is_null() && value.as_str() != Some(""))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    validate(&present)?;
    for fields in [
        ["dhcpd_start", "dhcpd_stop"],
        ["ip_subnet", "dhcpd_start"],
        ["ip_subnet", "dhcpd_stop"],
    ] {
        if !fields.iter().any(|key| patch.contains_key(*key)) {
            continue;
        }
        let combined: Settings = fields
            .into_iter()
            .filter_map(|key| {
                let value = patch.get(key).or_else(|| current.settings.get(key))?;
                if value.is_null() || value.as_str() == Some("") {
                    return None;
                }
                Some((key.to_owned(), value.clone()))
            })
            .collect();
        if combined.len() == fields.len() {
            validate(&combined)?;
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

pub fn check_protection(
    current: &Resource,
    action: Action,
) -> std::result::Result<(), VendorError> {
    if !allowed_purpose(&current.settings) {
        return Err(netman_error(
            Delivery::Rejected,
            "network purpose is not editable",
        ));
    }
    let protected: &[&str] = match action {
        Action::Update => &["attr_no_edit"],
        Action::Delete => &["attr_no_delete", "attr_hidden_id"],
        Action::Create => &[],
    };
    for &key in protected {
        if current
            .settings
            .get(key)
            .is_some_and(|v| !v.is_null() && v != &json!(false))
        {
            return Err(netman_error(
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
        .ok_or_else(|| netman_error(Delivery::Rejected, format!("missing network {key}")))
}

pub async fn create(
    client: &Client,
    settings: &Settings,
) -> std::result::Result<String, VendorError> {
    if !allowed_purpose(settings) {
        return Err(netman_error(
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
    let created = data
        .first()
        .ok_or_else(|| netman_error(Delivery::Unknown, "missing created network external_id"))?;
    if let Some(external_id) = nonempty_id(created, "external_id") {
        return Ok(external_id.to_owned());
    }
    let internal_id = nonempty_id(created, "_id").ok_or_else(|| {
        netman_error(
            Delivery::Unknown,
            "missing created network external_id and _id",
        )
    })?;
    let networks = client
        .legacy(Method::GET, "rest/networkconf", None)
        .await
        .map_err(|_| {
            netman_error(
                Delivery::Unknown,
                "could not read created network external_id",
            )
        })?;
    networks
        .iter()
        .find(|network| nonempty_id(network, "_id") == Some(internal_id))
        .and_then(|network| nonempty_id(network, "external_id"))
        .map(str::to_owned)
        .ok_or_else(|| netman_error(Delivery::Unknown, "created network external_id not found"))
}

fn nonempty_id<'a>(record: &'a Value, key: &str) -> Option<&'a str> {
    record[key].as_str().filter(|s| !s.trim().is_empty())
}

pub async fn update(
    client: &Client,
    current: &Resource,
    patch: &Settings,
) -> std::result::Result<(), VendorError> {
    check_protection(current, Action::Update)?;
    validate_update(current, patch)
        .map_err(|error| netman_error(Delivery::NotSent, error.to_string()))?;
    for key in patch.keys() {
        if matches(kinds::schema(Kind::Networks).read_only, key) || key == "purpose" {
            return Err(netman_error(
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
    check_protection(current, Action::Delete)?;
    let path = format!("networks/{}", id(&current.settings, "external_id")?);
    client.official(Method::DELETE, &path, None).await?;
    Ok(())
}
