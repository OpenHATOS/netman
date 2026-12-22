use netman_core::{
    engine::ChangeOptions,
    model::matches,
    protocol::{Body, PROTOCOL_VERSION, WireOrigin, WireRequest, WireResponse},
    store::{Interface, format_id},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, BufReader, Write},
    net::{IpAddr, Ipv4Addr},
    os::unix::net::UnixStream,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

const PREFIX: &str = "netman-test-";
const AUXILIARY: [&str; 3] = [
    "wifi_list",
    "unifi_firewall_zones_list",
    "unifi_firewall_policies_list",
];
const READ_ONLY: &[&str] = &[
    "_id",
    "id",
    "external_id",
    "legacy_id",
    "site_id",
    "metadata",
    "attr_*",
];

type Reply = Result<Value, String>;

pub fn socket_call(socket: &Path, tool: &str, inputs: Value) -> Reply {
    let Value::Object(inputs) = inputs else {
        panic!("object inputs");
    };
    let request = WireRequest {
        version: PROTOCOL_VERSION,
        controller: None,
        origin: WireOrigin {
            interface: Interface::Cli,
            client: None,
            actor: Some("live-test".into()),
            reason: None,
        },
        body: Body::Execute {
            tool: tool.into(),
            inputs,
            options: ChangeOptions::default(),
        },
    };
    let mut stream =
        UnixStream::connect(socket).map_err(|_| "socket connection failed".to_owned())?;
    let timeout = Some(Duration::from_secs(120));
    stream
        .set_read_timeout(timeout)
        .map_err(|_| "socket timeout setup failed".to_owned())?;
    stream
        .set_write_timeout(timeout)
        .map_err(|_| "socket timeout setup failed".to_owned())?;
    let mut request = serde_json::to_vec(&request).expect("encode request");
    request.push(b'\n');
    stream
        .write_all(&request)
        .map_err(|_| "socket write failed".to_owned())?;
    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .map_err(|_| "socket read failed".to_owned())?;
    match serde_json::from_str(&line).map_err(|_| "invalid socket response".to_owned())? {
        WireResponse::Ok(value) => Ok(value),
        WireResponse::Err { code, .. } => Err(code),
    }
}

pub fn run_socket(socket: &Path) {
    let interrupted = Arc::new(AtomicBool::new(false));
    let signal = signal_hook::flag::register(signal_hook::consts::SIGINT, interrupted.clone())
        .expect("install Ctrl-C handler");
    let result = catch_unwind(AssertUnwindSafe(|| {
        run(
            |tool, inputs| socket_call(socket, tool, inputs),
            &interrupted,
        );
    }));
    signal_hook::low_level::unregister(signal);
    if let Err(error) = result {
        resume_unwind(error);
    }
}

fn string<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing {key}"))
}

fn items(value: &Value) -> Vec<Value> {
    value["items"].as_array().expect("missing items").clone()
}

fn guard_name(name: &str) {
    assert!(
        name.starts_with(PREFIX),
        "write refused: name must start with netman-test-"
    );
}

fn fields(actual: &Value, expected: &Value, ignore: &[&str]) {
    let actual = actual.as_object().expect("expected object");
    let expected = expected.as_object().expect("expected object");
    let differences: BTreeSet<_> = actual
        .keys()
        .chain(expected.keys())
        .filter(|key| !matches(ignore, key) && actual.get(*key) != expected.get(*key))
        .collect();
    assert!(differences.is_empty(), "different fields: {differences:?}");
}

fn subnet_range(subnet: &str) -> Option<(u32, u32)> {
    let (ip, prefix) = subnet.split_once('/')?;
    let ip = u32::from(ip.parse::<Ipv4Addr>().ok()?);
    let prefix = prefix.parse::<u32>().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    Some((ip & mask, ip | !mask))
}

fn plan(networks: &[Value]) -> (u64, u64, String) {
    let mut vlans = (3900..=3999).filter(|vlan| {
        !networks
            .iter()
            .any(|n| n["settings"]["vlan"].as_u64() == Some(*vlan))
    });
    let first = vlans.next().expect("no free VLAN");
    let next = vlans.next().expect("no second free VLAN");
    let occupied: Vec<_> = networks
        .iter()
        .filter_map(|n| n["settings"].get("ip_subnet"))
        .filter(|v| !v.is_null() && v.as_str() != Some(""))
        .filter_map(|v| {
            let subnet = v.as_str().expect("invalid ip_subnet");
            let (ip, prefix) = subnet.split_once('/').expect("invalid ip_subnet");
            match ip.parse::<IpAddr>().expect("invalid ip_subnet") {
                IpAddr::V4(_) => Some(subnet_range(subnet).expect("invalid ip_subnet")),
                IpAddr::V6(_) => {
                    assert!(
                        prefix.parse::<u32>().is_ok_and(|p| p <= 128),
                        "invalid ip_subnet"
                    );
                    None
                }
            }
        })
        .collect();
    let subnet = (0..=255)
        .map(|x| format!("10.213.{x}.1/24"))
        .find(|candidate| {
            let (start, end) = subnet_range(candidate).unwrap();
            !occupied.iter().any(|(a, b)| start <= *b && *a <= end)
        })
        .expect("no free test subnet");
    (first, next, subnet)
}

struct Run<'a, F> {
    call: F,
    name: String,
    owned: Option<String>,
    previous: BTreeSet<String>,
    changes: BTreeSet<String>,
    recover_undo: bool,
    create_attempted: bool,
    interrupted: &'a AtomicBool,
    cleaning: bool,
}

impl<F: FnMut(&str, Value) -> Reply> Run<'_, F> {
    fn read(&mut self, tool: &str, inputs: Value) -> Value {
        (self.call)(tool, inputs).unwrap_or_else(|code| panic!("{tool} failed ({code})"))
    }

    fn networks(&mut self) -> Vec<Value> {
        items(&self.read("networks_list", json!({})))
    }

    fn owned_live(&mut self, id: &str) -> Value {
        let value = self.read("networks_show", json!({"target":id}));
        assert!(value["id"] == id, "exact ID read failed");
        guard_name(string(&value, "name"));
        assert!(value["name"] == self.name, "owned name changed");
        value
    }

    // Every write, including cleanup, goes through this guard.
    fn write(&mut self, tool: &str, inputs: Value, undo_delete: bool) -> Value {
        guard_name(&self.name);
        for name in inputs
            .get("name")
            .into_iter()
            .chain(inputs["settings"].get("name"))
        {
            guard_name(name.as_str().expect("invalid name"));
            assert!(name == &self.name, "wrong requested name");
        }
        if tool == "networks_create" {
            guard_name(string(&inputs, "name"));
            assert!(inputs["name"] == self.name, "wrong create name");
            for network in self.networks() {
                let name = string(&network, "name");
                assert!(!name.starts_with(PREFIX), "existing test network: {name}");
            }
        } else {
            let id = self.owned.clone().expect("no owned ID");
            if tool == "undo" {
                let target = string(&inputs, "target");
                assert!(
                    self.changes.contains(target),
                    "undo change was not made by this run"
                );
                let record = self.read("changes_show", json!({"target":target}));
                assert!(
                    record["finish"]["outcome"] == "succeeded",
                    "undo requires succeeded change"
                );
                assert!(
                    record["new"]["origin"]["actor"] == "live-test",
                    "wrong change actor"
                );
                assert!(
                    record["id"]
                        .as_i64()
                        .is_some_and(|id| format_id(id) == target),
                    "wrong history record ID"
                );
                assert!(
                    record["new"]["before"]["id"] == id && record["new"]["vendor_id"] == id,
                    "wrong change ID"
                );
                guard_name(string(&record["new"]["before"], "name"));
                assert!(
                    record["new"]["before"]["name"] == self.name,
                    "wrong change name"
                );
                if undo_delete {
                    assert!(
                        record["new"]["action"] == "delete",
                        "undo requires delete record"
                    );
                    assert!(
                        !self
                            .networks()
                            .iter()
                            .any(|n| n["id"] == id || n["name"] == self.name),
                        "deleted ID or test name still exists"
                    );
                } else {
                    assert!(
                        record["new"]["action"] == "update",
                        "undo requires update record"
                    );
                    self.owned_live(&id);
                }
            } else {
                assert!(
                    matches!(tool, "networks_update" | "networks_delete"),
                    "unexpected write tool"
                );
                assert!(inputs["target"] == id, "wrong target ID");
                self.owned_live(&id);
            }
        }
        assert!(
            self.cleaning || !self.interrupted.load(Ordering::SeqCst),
            "test interrupted"
        );
        if tool == "networks_create" {
            self.create_attempted = true;
        }
        if undo_delete {
            self.recover_undo = true;
        }
        let response =
            (self.call)(tool, inputs).unwrap_or_else(|code| panic!("{tool} failed ({code})"));
        if let Some(change_id) = response["change_id"].as_str() {
            self.changes.insert(change_id.into());
        }
        response
    }

    fn aux(&mut self) -> Vec<Vec<String>> {
        AUXILIARY
            .iter()
            .map(|tool| {
                let mut names: Vec<_> = items(&self.read(tool, json!({})))
                    .iter()
                    .map(|n| string(n, "name").to_owned())
                    .collect();
                names.sort();
                names
            })
            .collect()
    }

    fn cleanup(&mut self) {
        self.cleaning = true;
        let networks = self.networks();
        if self.recover_undo {
            let found: Vec<_> = networks.iter().filter(|n| n["name"] == self.name).collect();
            assert!(
                found.len() == 1,
                "cleanup could not identify exactly one recreated ID"
            );
            let id = string(found[0], "id");
            assert!(
                !self.previous.contains(id),
                "recreated ID existed before test"
            );
            self.owned_live(id);
            self.owned = Some(id.into());
        }
        if let Some(id) = self.owned.clone() {
            if networks.iter().any(|n| n["id"] == id) {
                self.write("networks_delete", json!({"target":id}), false);
            }
            assert!(
                !self
                    .networks()
                    .iter()
                    .any(|n| n["id"] == id || n["name"] == self.name),
                "cleanup verification failed"
            );
        }
    }

    fn sequence(&mut self, interrupted: &AtomicBool) {
        let before = self.networks();
        for n in &before {
            let name = string(n, "name");
            assert!(!name.starts_with(PREFIX), "existing test network: {name}");
        }
        self.previous = before.iter().map(|n| string(n, "id").to_owned()).collect();
        let before_aux = self.aux();
        let (vlan, next_vlan, subnet) = plan(&before);
        eprintln!(
            "planned test network {} VLAN {vlan} subnet {subnet}",
            self.name
        );
        let check = || assert!(!interrupted.load(Ordering::SeqCst), "test interrupted");
        check();
        let created = self.write(
            "networks_create",
            json!({"name":self.name,"vlan":vlan,"settings":{"ip_subnet":subnet,"dhcpd_enabled":false}}),
            false,
        );
        let id = if let Some(id) = created["resource"]["id"].as_str() {
            id.to_owned()
        } else {
            // The write may have succeeded even if its read-back failed. Use the
            // stored ID only when the service records this run's create.
            let change = self.read(
                "changes_show",
                json!({"target":string(&created,"change_id")}),
            );
            assert!(
                change["new"]["action"] == "create"
                    && change["new"]["name"] == self.name
                    && change["new"]["origin"]["actor"] == "live-test",
                "unverified create record"
            );
            string(&change["new"], "vendor_id").to_owned()
        };
        assert!(
            !self.previous.contains(&id),
            "created ID existed before test"
        );
        self.owned = Some(id.clone());
        self.create_attempted = false;
        let initial = self.owned_live(&id);
        assert!(
            created["resource"]["id"].is_string(),
            "create read-back missing ID"
        );
        assert!(
            initial["settings"]["vlan"] == vlan,
            "different fields: vlan"
        );
        assert!(
            initial["settings"]["dhcpd_enabled"] == false,
            "different fields: dhcpd_enabled"
        );
        assert!(
            initial["settings"]["ip_subnet"] == subnet,
            "different fields: ip_subnet"
        );
        let restored = self.vlan_roundtrip(&id, &initial, vlan, next_vlan, &check);
        self.report_policies(&before_aux[2]);
        check();
        let deleted = self.write("networks_delete", json!({"target":id}), false);
        check();
        let recreated = self.write("undo", json!({"target":string(&deleted,"change_id")}), true);
        let new_id = string(&recreated["resource"], "id").to_owned();
        assert!(new_id != id, "recreated ID did not change");
        assert!(
            !self.previous.contains(&new_id),
            "recreated ID existed before test"
        );
        let recreated = self.owned_live(&new_id);
        self.owned = Some(new_id.clone());
        self.recover_undo = false;
        fields(&recreated["settings"], &restored["settings"], READ_ONLY);
        self.report_policies(&before_aux[2]);
        check();
        self.write("networks_delete", json!({"target":new_id}), false);
        self.cleanup();
        self.owned = None;
        self.verify_snapshot(before, &before_aux);
        check();
    }

    fn vlan_roundtrip(
        &mut self,
        id: &str,
        initial: &Value,
        vlan: u64,
        next_vlan: u64,
        check: &impl Fn(),
    ) -> Value {
        let priority = if initial["settings"]["ipv6_ra_priority"] == "high" {
            "low"
        } else {
            "high"
        };
        // Domain name and IPv6 router-advertisement priority are per-network
        // settings; avoid changing gateway-wide UPnP behaviour.
        let domain = if initial["settings"]["domain_name"] == "netman-test.invalid" {
            "other-test.invalid"
        } else {
            "netman-test.invalid"
        };
        let settings = json!({"domain_name":domain,"ipv6_ra_priority":priority});
        check();
        self.write(
            "networks_update",
            json!({"target":id,"settings":settings}),
            false,
        );
        let configured = self.owned_live(id);
        for (key, value) in settings.as_object().unwrap() {
            assert!(
                configured["settings"][key] == *value,
                "different fields: {key}"
            );
        }
        check();
        let updated = self.write(
            "networks_update",
            json!({"target":id,"vlan":next_vlan}),
            false,
        );
        let effects = updated["side_effects"]
            .as_array()
            .expect("missing side_effects");
        let paths: Vec<_> = effects
            .iter()
            .map(|effect| string(effect, "path"))
            .collect();
        assert!(paths.is_empty(), "VLAN update side effects: {paths:?}");
        assert!(
            updated["resource"]["id"] == id,
            "missing update read-back ID"
        );
        let current = self.owned_live(id);
        assert!(
            current["settings"]["vlan"] == next_vlan,
            "different fields: vlan"
        );
        for (key, value) in settings.as_object().unwrap() {
            assert!(
                current["settings"][key] == *value,
                "different fields: {key}"
            );
        }
        check();
        self.write(
            "undo",
            json!({"target":string(&updated,"change_id")}),
            false,
        );
        let restored = self.owned_live(id);
        assert!(
            restored["settings"]["vlan"] == vlan,
            "different fields: vlan"
        );
        restored
    }

    fn report_policies(&mut self, before: &[String]) {
        let during = self.aux();
        let added = during[2]
            .iter()
            .filter(|name| !before.contains(name))
            .count();
        if added > 0 {
            eprintln!("automatic firewall policies while test network exists: {added}");
        }
    }

    fn verify_snapshot(&mut self, before: Vec<Value>, before_aux: &[Vec<String>]) {
        let after = self.networks();
        let by_id = |networks: Vec<Value>| {
            networks
                .into_iter()
                .map(|n| (string(&n, "id").to_owned(), n))
                .collect::<BTreeMap<_, _>>()
        };
        let count = before.len();
        assert!(count == after.len(), "different network count");
        let before = by_id(before);
        let after = by_id(after);
        assert!(
            before.len() == count && after.len() == count,
            "duplicate network ID"
        );
        assert!(
            before.keys().eq(after.keys()),
            "different network IDs/count"
        );
        for (id, value) in before {
            fields(&after[&id], &value, &["settings"]);
            fields(&after[&id]["settings"], &value["settings"], &[]);
        }
        let after_aux = self.aux();
        for (index, tool) in AUXILIARY.iter().enumerate() {
            assert!(
                before_aux[index] == after_aux[index],
                "different names/count: {tool}"
            );
        }
    }
}

pub fn run<F: FnMut(&str, Value) -> Reply>(call: F, interrupted: &AtomicBool) {
    let temp = tempfile::Builder::new()
        .prefix(PREFIX)
        .tempdir()
        .expect("generate random test name");
    let name = temp
        .path()
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let mut run = Run {
        call,
        name,
        owned: None,
        previous: BTreeSet::new(),
        changes: BTreeSet::new(),
        recover_undo: false,
        create_attempted: false,
        interrupted,
        cleaning: false,
    };
    let result = catch_unwind(AssertUnwindSafe(|| run.sequence(interrupted)));
    if let Err(error) = result {
        if run.create_attempted
            || ((run.owned.is_some() || run.recover_undo)
                && catch_unwind(AssertUnwindSafe(|| run.cleanup())).is_err())
        {
            eprintln!(
                "cleanup failed for {}; remove with: netman --socket \"$NETMAN_LIVE_SOCKET\" networks delete '{}'",
                run.name, run.name
            );
        }
        resume_unwind(error);
    }
}

#[cfg(test)]
mod guard_tests {
    use super::*;

    #[test]
    fn live_guard_rejects_requested_and_current_names() {
        for (run_name, requested, actual) in [
            ("ordinary", "ordinary", "ordinary"),
            ("netman-test-owned", "ordinary", "netman-test-owned"),
            ("netman-test-owned", "netman-test-owned", "ordinary"),
        ] {
            let mut writes = 0;
            let mut run = Run {
                call: |tool: &str, _| {
                    if tool == "networks_show" {
                        Ok(json!({"id":"owned","name":actual}))
                    } else {
                        writes += 1;
                        Ok(json!({}))
                    }
                },
                name: run_name.into(),
                owned: Some("owned".into()),
                previous: BTreeSet::new(),
                changes: BTreeSet::new(),
                recover_undo: false,
                create_attempted: false,
                interrupted: &AtomicBool::new(false),
                cleaning: false,
            };
            let result = catch_unwind(AssertUnwindSafe(|| {
                run.write(
                    "networks_update",
                    json!({"target":"owned","name":requested}),
                    false,
                )
            }));
            assert!(result.is_err());
            assert_eq!(writes, 0);
        }
    }

    #[test]
    fn live_guard_rejects_undo_not_made_by_this_run() {
        let mut calls = 0;
        let mut run = Run {
            call: |_: &str, _| {
                calls += 1;
                Ok(json!({}))
            },
            name: "netman-test-owned".into(),
            owned: Some("owned".into()),
            previous: BTreeSet::new(),
            changes: BTreeSet::new(),
            recover_undo: false,
            create_attempted: false,
            interrupted: &AtomicBool::new(false),
            cleaning: false,
        };
        assert!(
            catch_unwind(AssertUnwindSafe(|| run.write(
                "undo",
                json!({"target":"chg_9999"}),
                true
            )))
            .is_err()
        );
        assert_eq!(calls, 0);
    }
}
