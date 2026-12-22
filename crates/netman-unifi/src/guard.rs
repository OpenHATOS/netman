use crate::client::Client;
use netman_core::{
    adapter::{GuardFinding, Planned},
    store::Action,
};
use reqwest::{Method, Url};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr, UdpSocket},
};

pub(crate) struct OwnPath {
    pub network_ids: BTreeMap<String, String>,
}

fn addresses(controller: &Url) -> Vec<SocketAddr> {
    controller.socket_addrs(|| None).unwrap_or_default()
}

pub(crate) fn local_ip(controller: &Url) -> Option<IpAddr> {
    addresses(controller).into_iter().find_map(|address| {
        let bind = if address.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind).ok()?;
        socket.connect(address).ok()?;
        Some(socket.local_addr().ok()?.ip())
    })
}

#[derive(Clone, Copy)]
struct Subnet {
    ip: IpAddr,
    prefix: u32,
}

impl Subnet {
    fn parse(value: &Value) -> Option<Self> {
        let (ip, prefix) = value.as_str()?.split_once('/')?;
        let ip: IpAddr = ip.parse().ok()?;
        let prefix = prefix.parse().ok()?;
        (prefix <= if ip.is_ipv4() { 32 } else { 128 }).then_some(Self { ip, prefix })
    }

    fn contains(self, ip: IpAddr) -> bool {
        match (self.ip, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                (u32::from(a) ^ u32::from(b)).leading_zeros() >= self.prefix
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                (u128::from(a) ^ u128::from(b)).leading_zeros() >= self.prefix
            }
            _ => false,
        }
    }

    fn overlaps(self, other: Self) -> bool {
        self.contains(other.ip) || other.contains(self.ip)
    }
}

fn name(value: &Value) -> String {
    clean(value["name"].as_str().unwrap_or("unnamed"))
}

// Match the terminal output sanitizer before bounding names for guard reasons.
fn clean(text: &str) -> String {
    let mut result = String::new();
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' | '\u{009b}' | '\u{0090}' | '\u{009d}' | '\u{009e}' | '\u{009f}' => {
                let next = match ch {
                    '\x1b' => chars.next(),
                    '\u{009b}' => Some('['),
                    _ => Some(']'),
                };
                match next {
                    Some('[') => {
                        for c in chars.by_ref() {
                            if ('\x40'..='\x7e').contains(&c) {
                                break;
                            }
                        }
                    }
                    Some(']' | 'P' | '^' | '_') => {
                        while let Some(c) = chars.next() {
                            if c == '\x07'
                                || c == '\u{009c}'
                                || (c == '\x1b' && chars.next() == Some('\\'))
                            {
                                break;
                            }
                        }
                    }
                    Some(c) if ('\x20'..='\x2f').contains(&c) => {
                        for c in chars.by_ref() {
                            if ('\x30'..='\x7e').contains(&c) {
                                break;
                            }
                        }
                    }
                    _ => {}
                }
            }
            c if !c.is_control()
                && !matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{feff}' | '\u{00ad}' | '\u{034f}' | '\u{180e}') =>
            {
                result.push(c);
            }
            _ => {}
        }
    }
    let result: String = result.chars().take(100).collect();
    if result.trim().is_empty() {
        "unnamed".into()
    } else {
        result
    }
}

fn risky(reason: String) -> GuardFinding {
    GuardFinding::Risky(vec![reason])
}

fn protect_ip(path: &mut OwnPath, networks: &[Value], ip: IpAddr, why: &str) -> bool {
    let mut found = false;
    for network in networks {
        if let Some(id) = network["_id"].as_str()
            && Subnet::parse(&network["ip_subnet"]).is_some_and(|subnet| subnet.contains(ip))
        {
            path.network_ids
                .entry(id.to_owned())
                .or_insert_with(|| why.to_owned());
            found = true;
        }
    }
    found
}

fn conflict_check(
    networks: &[Value],
    patch: &netman_core::model::Settings,
    current_id: Option<&str>,
) -> GuardFinding {
    let subnet = patch.get("ip_subnet").and_then(Subnet::parse);
    let vlan = patch.get("vlan").and_then(Value::as_u64);
    if patch.contains_key("ip_subnet") && subnet.is_none() {
        return risky("The network ip_subnet cannot be checked for conflicts.".into());
    }
    if patch.contains_key("vlan") && vlan.is_none() {
        return risky("The network vlan cannot be checked for conflicts.".into());
    }
    for network in networks {
        if current_id.is_some() && network["_id"].as_str() == current_id {
            continue;
        }
        if let Some(subnet) = subnet {
            let existing = &network["ip_subnet"];
            if let Some(other) = Subnet::parse(existing) {
                if subnet.overlaps(other) {
                    return risky(format!(
                        "The new subnet overlaps network {}.",
                        name(network)
                    ));
                }
            } else if !existing.is_null() {
                return risky(format!(
                    "Network {} has an invalid ip_subnet; an overlap cannot be checked.",
                    name(network)
                ));
            }
        }
        if let Some(vlan) = vlan {
            let existing = &network["vlan"];
            if let Some(other) = existing.as_u64() {
                if vlan == other {
                    return risky(format!("Network {} already uses this VLAN.", name(network)));
                }
            } else if !existing.is_null() {
                return risky(format!(
                    "Network {} has an invalid vlan; VLAN reuse cannot be checked.",
                    name(network)
                ));
            }
        }
    }
    GuardFinding::Safe
}

fn usable_mac(value: &Value) -> Option<&str> {
    value.as_str().filter(|mac| !mac.trim().is_empty())
}

fn device_path(
    path: &mut OwnPath,
    networks: &[Value],
    devices: &[Value],
    station: &Value,
    console: &[SocketAddr],
) -> bool {
    let mut complete = true;
    let mut found = false;
    for key in ["sw_mac", "ap_mac"] {
        if let Some(value) = station.get(key) {
            if let Some(mac) = usable_mac(value) {
                found = true;
                if !follow_uplink(path, networks, devices, mac, console) {
                    complete = false;
                }
            } else {
                complete = false;
            }
        }
    }
    found && complete
}

fn follow_uplink<'a>(
    path: &mut OwnPath,
    networks: &[Value],
    devices: &'a [Value],
    mut mac: &'a str,
    console: &[SocketAddr],
) -> bool {
    let mut visited = BTreeSet::new();
    let mut complete = true;
    loop {
        if !visited.insert(mac.to_ascii_lowercase()) {
            return false;
        }
        let Some(device) = devices.iter().find(|device| {
            device["mac"]
                .as_str()
                .is_some_and(|m| m.eq_ignore_ascii_case(mac))
        }) else {
            return false;
        };
        let kind = match device["type"].as_str() {
            Some("usw") => "switch",
            Some("uap") => "access point",
            _ => "device",
        };
        let why = format!("{kind} {} is managed through it", name(device));
        let mut gateway = matches!(device["type"].as_str(), Some("udm" | "ugw" | "uxg"))
            || device["is_gateway"].as_bool() == Some(true);
        let mut matched = false;
        for field in ["ip", "lan_ip", "connect_request_ip"] {
            if let Some(ip) = device[field]
                .as_str()
                .and_then(|s| s.parse::<IpAddr>().ok())
            {
                matched |= protect_ip(path, networks, ip, &why);
                gateway |= console.iter().any(|address| address.ip() == ip);
            }
        }
        complete &= matched;
        if let Some(uplink) = usable_mac(&device["uplink"]["uplink_mac"]) {
            mac = uplink;
        } else {
            return complete && gateway;
        }
    }
}

pub(crate) async fn check(
    client: &Client,
    controller: &Url,
    local: Option<IpAddr>,
    planned: &Planned<'_>,
) -> GuardFinding {
    if planned.action == Action::Update
        && planned.patch.len() == 1
        && planned.patch.contains_key("name")
    {
        return GuardFinding::Safe;
    }
    let target = planned.current.map_or_else(
        || "The new network".into(),
        |r| format!("Network {}", clean(&r.name)),
    );
    let unknown = |why: &str| risky(format!("{target} may affect the connection because {why}."));
    let Ok(networks) = client.legacy(Method::GET, "rest/networkconf", None).await else {
        return unknown("the network list could not be read");
    };
    if planned.action == Action::Create {
        return conflict_check(&networks, planned.patch, None);
    }
    let Some(id) = planned
        .current
        .and_then(|r| r.settings.get("_id"))
        .and_then(Value::as_str)
    else {
        return unknown("its network ID is missing");
    };
    if planned.action == Action::Update {
        let conflict = conflict_check(&networks, planned.patch, Some(id));
        if conflict != GuardFinding::Safe {
            return conflict;
        }
    }
    let mut path = OwnPath {
        network_ids: BTreeMap::new(),
    };
    let local = local.or_else(|| local_ip(controller));
    let mut incomplete = None;
    let console = addresses(controller);
    if console.is_empty() {
        incomplete = Some("the console address could not be resolved");
    }
    for address in &console {
        if !protect_ip(
            &mut path,
            &networks,
            address.ip(),
            "the console's address is in it",
        ) {
            incomplete = Some("the console address does not match a network");
        }
    }
    let stations = client.legacy(Method::GET, "stat/sta", None).await;
    let devices = client.legacy(Method::GET, "stat/device", None).await;
    if let Ok(stations) = stations {
        let station = stations.iter().find(|s| {
            local.is_some() && s["ip"].as_str().and_then(|ip| ip.parse::<IpAddr>().ok()) == local
        });
        if let Some(station) = station {
            if let Some(network_id) = station["network_id"]
                .as_str()
                .filter(|id| networks.iter().any(|n| n["_id"] == *id))
            {
                path.network_ids.insert(
                    network_id.to_owned(),
                    "this computer is connected through it".into(),
                );
            } else {
                incomplete = Some("the client network could not be identified");
            }
            if let Ok(devices) = devices {
                if !device_path(&mut path, &networks, &devices, station, &console) {
                    incomplete = Some("an uplink device or its network could not be identified");
                }
            } else {
                incomplete = Some("the device list could not be read");
            }
        } else {
            incomplete = Some("this computer has no matching client entry");
        }
    } else {
        incomplete = Some("the client list could not be read");
    }
    if let Some(why) = path.network_ids.get(id) {
        return risky(format!("{target} matters because {why}."));
    }
    if !networks.iter().any(|n| n["_id"] == id) {
        return unknown("it was not found in the network list");
    }
    incomplete.map_or(GuardFinding::Safe, unknown)
}
