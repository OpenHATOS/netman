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

fn clean(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(100)
        .collect();
    if cleaned.trim().is_empty() {
        "unnamed".into()
    } else {
        cleaned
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

fn create_check(networks: &[Value], patch: &netman_core::model::Settings) -> GuardFinding {
    let subnet = patch.get("ip_subnet").and_then(Subnet::parse);
    let vlan = patch.get("vlan").and_then(Value::as_u64);
    for network in networks {
        if subnet
            .zip(Subnet::parse(&network["ip_subnet"]))
            .is_some_and(|(a, b)| a.overlaps(b))
        {
            return risky(format!(
                "The new subnet overlaps network {}.",
                name(network)
            ));
        }
        if vlan.is_some() && vlan == network["vlan"].as_u64() {
            return risky(format!("Network {} already uses this VLAN.", name(network)));
        }
    }
    GuardFinding::Safe
}

fn device_path(path: &mut OwnPath, networks: &[Value], devices: &[Value], station: &Value) -> bool {
    let mut stack: Vec<&str> = ["sw_mac", "ap_mac"]
        .iter()
        .filter_map(|key| station[*key].as_str())
        .filter(|mac| !mac.is_empty())
        .collect();
    let mut visited = BTreeSet::new();
    let mut complete = true;
    while let Some(mac) = stack.pop() {
        if !visited.insert(mac.to_ascii_lowercase()) {
            continue;
        }
        let Some(device) = devices.iter().find(|device| {
            device["mac"]
                .as_str()
                .is_some_and(|m| m.eq_ignore_ascii_case(mac))
        }) else {
            complete = false;
            continue;
        };
        let kind = match device["type"].as_str() {
            Some("usw") => "switch",
            Some("uap") => "access point",
            _ => "device",
        };
        let why = format!("{kind} {} is managed through it", name(device));
        if !device["ip"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .is_some_and(|ip| protect_ip(path, networks, ip, &why))
        {
            complete = false;
        }
        if let Some(uplink) = device["uplink"]["uplink_mac"]
            .as_str()
            .filter(|mac| !mac.is_empty())
        {
            stack.push(uplink);
        }
    }
    complete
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
    let target = planned
        .current
        .map_or_else(|| "new network".into(), |r| clean(&r.name));
    let unknown = |why: &str| {
        risky(format!(
            "Network {target} may affect the connection because {why}."
        ))
    };
    let Ok(networks) = client.legacy(Method::GET, "rest/networkconf", None).await else {
        return unknown("the network list could not be read");
    };
    if planned.action == Action::Create {
        return create_check(&networks, planned.patch);
    }
    let Some(id) = planned
        .current
        .and_then(|r| r.settings.get("_id"))
        .and_then(Value::as_str)
    else {
        return unknown("its network ID is missing");
    };
    let mut path = OwnPath {
        network_ids: BTreeMap::new(),
    };
    let local = local.or_else(|| local_ip(controller));
    let mut incomplete = None;
    let console = addresses(controller);
    if console.is_empty() {
        incomplete = Some("the console address could not be resolved");
    }
    for address in console {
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
                if !device_path(&mut path, &networks, &devices, station) {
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
        return risky(format!("Network {target} matters because {why}."));
    }
    if !networks.iter().any(|n| n["_id"] == id) {
        return unknown("it was not found in the network list");
    }
    incomplete.map_or(GuardFinding::Safe, unknown)
}
