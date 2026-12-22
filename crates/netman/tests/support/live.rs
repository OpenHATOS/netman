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
    time::{Duration, Instant},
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

#[derive(Debug)]
pub struct CallError {
    code: String,
    change_id: Option<String>,
}

impl From<&str> for CallError {
    fn from(code: &str) -> Self {
        Self {
            code: code.into(),
            change_id: None,
        }
    }
}
impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.code)
    }
}
type Reply = Result<Value, CallError>;
const READ_TIMEOUT: Duration = Duration::from_secs(60);
const POLL_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WriteKind {
    Create,
    Update,
    Delete,
    Recreate,
}
#[derive(Clone, Debug)]
enum WriteEnd {
    Never,
    NotDone,
    Succeeded(WriteKind),
    Unknown(WriteKind, Option<String>),
}

impl CallError {
    fn definitely_not_done(&self) -> bool {
        self.code.starts_with("vendor HTTP ")
            || matches!(
                self.code.as_str(),
                "refused"
                    | "usage"
                    | "protected"
                    | "conflict"
                    | "unsettled"
                    | "locked"
                    | "lock_timeout"
                    | "not_found"
                    | "ambiguous"
                    | "config"
                    | "unsupported"
                    | "vendor"
                    | "socket connection failed"
                    | "socket timeout setup failed"
            )
    }
}

pub fn socket_call(socket: &Path, tool: &str, inputs: Value, timeout: Duration) -> Reply {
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
        UnixStream::connect(socket).map_err(|_| CallError::from("socket connection failed"))?;
    let timeout = Some(timeout);
    stream
        .set_read_timeout(timeout)
        .map_err(|_| CallError::from("socket timeout setup failed"))?;
    stream
        .set_write_timeout(timeout)
        .map_err(|_| CallError::from("socket timeout setup failed"))?;
    let mut request = serde_json::to_vec(&request).expect("encode request");
    request.push(b'\n');
    stream
        .write_all(&request)
        .map_err(|_| CallError::from("socket write failed"))?;
    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .map_err(|_| CallError::from("socket read failed"))?;
    match serde_json::from_str(&line).map_err(|_| CallError::from("invalid socket response"))? {
        WireResponse::Ok(value) => Ok(value),
        WireResponse::Err {
            code,
            details,
            message,
            ..
        } => Err(CallError {
            code: if code == "usage"
                && message == "response exceeds 4 MiB"
                && netman_core::catalog::find(tool)
                    .is_some_and(|op| op.class == netman_core::catalog::OpClass::Config)
            {
                "outcome_unknown".into()
            } else if code == "vendor" {
                message
                    .strip_prefix("HTTP ")
                    .and_then(|s| s.get(..3))
                    .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                    .map_or(code.clone(), |status| format!("vendor HTTP {status}"))
            } else {
                code
            },
            change_id: details["change_id"].as_str().map(str::to_owned),
        }),
    }
}

pub fn run_socket(socket: &Path) {
    let socket = std::path::absolute(socket).expect("resolve service socket path");
    let interrupted = Arc::new(AtomicBool::new(false));
    let signals = [
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGTERM,
        signal_hook::consts::SIGHUP,
    ]
    .map(|signal| {
        signal_hook::flag::register(signal, interrupted.clone()).expect("install signal handler")
    });
    let result = catch_unwind(AssertUnwindSafe(|| {
        run_with(
            &socket,
            |tool, inputs, timeout| socket_call(&socket, tool, inputs, timeout),
            &interrupted,
            std::thread::sleep,
            |line| eprintln!("{line}"),
        );
    }));
    for signal in signals {
        signal_hook::low_level::unregister(signal);
    }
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
    fallback_id: Option<String>,
    previous: BTreeSet<String>,
    changes: BTreeSet<String>,
    last: WriteEnd,
    interrupted: &'a AtomicBool,
    cleaning: bool,
    wait: &'a mut dyn FnMut(Duration),
}

impl<F: FnMut(&str, Value, Duration) -> Reply> Run<'_, F> {
    fn read(&mut self, tool: &str, inputs: &Value) -> Value {
        self.check_interrupt();
        let started = Instant::now();
        let mut waited = Duration::ZERO;
        let response = loop {
            let timeout = if self.cleaning {
                Duration::from_secs(30)
                    .saturating_sub(started.elapsed().max(waited))
                    .max(Duration::from_millis(1))
            } else {
                READ_TIMEOUT
            };
            match (self.call)(tool, inputs.clone(), timeout) {
                Ok(response) => break response,
                Err(code) => {
                    if !self.cleaning
                        || started.elapsed().max(waited) + POLL_INTERVAL > Duration::from_secs(30)
                    {
                        panic!("{tool} failed ({code})");
                    }
                    (self.wait)(POLL_INTERVAL);
                    waited += POLL_INTERVAL;
                }
            }
        };
        self.check_interrupt();
        response
    }

    fn check_interrupt(&self) {
        assert!(
            self.cleaning || !self.interrupted.load(Ordering::SeqCst),
            "test interrupted"
        );
    }

    fn networks(&mut self) -> Vec<Value> {
        items(&self.read("networks_list", &json!({})))
    }

    fn owned_live(&mut self, id: &str) -> Value {
        let value = self.read("networks_show", &json!({"target":id}));
        assert!(value["id"] == id, "exact ID read failed");
        guard_name(string(&value, "name"));
        assert!(value["name"] == self.name, "owned name changed");
        value
    }

    // Every write, including cleanup, goes through this guard.
    fn guard_write(&mut self, tool: &str, inputs: &Value, undo_delete: bool) {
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
            guard_name(string(inputs, "name"));
            assert!(inputs["name"] == self.name, "wrong create name");
            for network in self.networks() {
                let name = string(&network, "name");
                assert!(!name.starts_with(PREFIX), "existing test network: {name}");
            }
        } else {
            let id = self.owned.clone().expect("no owned ID");
            if tool == "undo" {
                let target = string(inputs, "target");
                assert!(
                    self.changes.contains(target),
                    "undo change was not made by this run"
                );
                let record = self.read("changes_show", &json!({"target":target}));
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
    }

    fn write(&mut self, tool: &str, inputs: Value, undo_delete: bool) -> Value {
        self.guard_write(tool, &inputs, undo_delete);
        self.check_interrupt();
        let kind = match tool {
            "networks_create" => WriteKind::Create,
            "networks_delete" => WriteKind::Delete,
            "undo" if undo_delete => WriteKind::Recreate,
            _ => WriteKind::Update,
        };
        if matches!(kind, WriteKind::Create | WriteKind::Recreate) {
            self.fallback_id = None;
        }
        let deleted_id = if kind == WriteKind::Recreate {
            self.owned.take()
        } else {
            None
        };
        self.last = WriteEnd::Unknown(kind, None);
        let response = match (self.call)(tool, inputs, READ_TIMEOUT) {
            Ok(response) => response,
            Err(error) => {
                self.last = if error.definitely_not_done() {
                    WriteEnd::NotDone
                } else {
                    WriteEnd::Unknown(kind, error.change_id.clone())
                };
                panic!("{tool} failed ({error})");
            }
        };
        let change_id = response["change_id"].as_str().map(str::to_owned);
        let id = change_id.as_ref().expect("missing change_id");
        self.changes.insert(id.clone());
        if kind != WriteKind::Delete {
            self.last = WriteEnd::Unknown(kind, change_id);
            let id = string(&response, "resource_id");
            assert!(!id.is_empty(), "missing id");
            if matches!(kind, WriteKind::Create | WriteKind::Recreate) {
                assert!(
                    !self.previous.contains(id),
                    "created ID existed before test"
                );
                assert!(
                    deleted_id.as_deref() != Some(id),
                    "recreated ID did not change"
                );
                self.fallback_id = Some(id.into());
                self.owned_live(id);
                self.owned = Some(id.into());
            } else {
                assert!(
                    self.owned.as_deref() == Some(id),
                    "missing update read-back ID"
                );
            }
        }
        self.last = WriteEnd::Succeeded(kind);
        response
    }

    fn aux(&mut self) -> Vec<Vec<String>> {
        AUXILIARY
            .iter()
            .map(|tool| {
                let mut names: Vec<_> = items(&self.read(tool, &json!({})))
                    .iter()
                    .map(|n| string(n, "name").to_owned())
                    .collect();
                names.sort();
                names
            })
            .collect()
    }

    fn cleanup(&mut self, emit: &mut impl FnMut(String)) {
        assert!(!self.cleaning, "cleanup already started");
        self.cleaning = true;
        match self.last.clone() {
            WriteEnd::Never => return,
            WriteEnd::Unknown(WriteKind::Delete, _) | WriteEnd::Succeeded(WriteKind::Delete) => {
                self.poll_deleted();
                return;
            }
            WriteEnd::Unknown(kind, change_id) => {
                self.wait_for_settlement(change_id.as_deref());
                if matches!(kind, WriteKind::Create | WriteKind::Recreate)
                    && !self.recover_created(emit)
                {
                    return;
                }
            }
            WriteEnd::NotDone | WriteEnd::Succeeded(_) => {}
        }
        let networks = self.networks();
        if self.absent(&networks) {
            return;
        }
        if let Some(id) = self.owned.clone()
            && networks.iter().any(|n| n["id"] == id)
        {
            let sent = catch_unwind(AssertUnwindSafe(|| {
                self.write("networks_delete", json!({"target":id}), false)
            }));
            if let Err(error) = sent {
                if matches!(self.last, WriteEnd::Unknown(WriteKind::Delete, _)) {
                    self.poll_deleted();
                    return;
                }
                let networks = self.networks();
                if self.absent(&networks) {
                    return;
                }
                resume_unwind(error);
            }
        }
        let networks = self.networks();
        assert!(self.absent(&networks), "cleanup verification failed");
    }

    fn absent(&self, networks: &[Value]) -> bool {
        !networks.iter().any(|n| {
            n["name"] == self.name || self.owned.as_deref().is_some_and(|id| n["id"] == id)
        })
    }

    fn poll_deleted(&mut self) {
        let started = Instant::now();
        let mut waited = Duration::ZERO;
        let limit = Duration::from_secs(30);
        loop {
            let elapsed = started.elapsed().max(waited);
            if elapsed >= limit {
                break;
            }
            let timeout = limit.saturating_sub(elapsed).min(POLL_INTERVAL);
            if let Ok(list) = (self.call)("networks_list", json!({}), timeout)
                && let Some(networks) = list["items"].as_array()
                && self.absent(networks)
            {
                return;
            }
            let elapsed = started.elapsed().max(waited);
            if elapsed >= limit {
                break;
            }
            let remaining = limit.saturating_sub(elapsed);
            if remaining <= Duration::from_secs(1) {
                break;
            }
            let delay = remaining
                .saturating_sub(Duration::from_secs(1))
                .min(POLL_INTERVAL);
            (self.wait)(delay);
            waited += delay;
        }
        // Reserve the final second for a last bounded read.
        panic!("delete outcome remains unclear after polling");
    }

    fn wait_for_settlement(&mut self, change_id: Option<&str>) {
        let started = Instant::now();
        let mut waited = Duration::ZERO;
        let limit = Duration::from_secs(15);
        loop {
            let elapsed = started.elapsed().max(waited);
            if elapsed >= limit {
                return;
            }
            if let Some(id) = change_id
                && let Ok(record) = (self.call)(
                    "changes_show",
                    json!({"target":id}),
                    limit.saturating_sub(elapsed).min(POLL_INTERVAL),
                )
                && matches!(
                    record["finish"]["outcome"].as_str(),
                    Some("succeeded" | "failed")
                )
            {
                return;
            }
            let elapsed = started.elapsed().max(waited);
            if elapsed >= limit {
                return;
            }
            let delay = limit.saturating_sub(elapsed).min(POLL_INTERVAL);
            (self.wait)(delay);
            waited += delay;
        }
    }

    fn recover_created(&mut self, emit: &mut impl FnMut(String)) -> bool {
        for attempt in 0..2 {
            let networks = self.networks();
            assert!(
                !networks.iter().any(|n| self
                    .fallback_id
                    .as_deref()
                    .is_some_and(|id| n["id"] == id)
                    && n["name"] != self.name),
                "candidate name changed"
            );
            let found: Vec<_> = networks.iter().filter(|n| n["name"] == self.name).collect();
            match found.as_slice() {
                [] if attempt == 0 => (self.wait)(POLL_INTERVAL),
                [] => {
                    emit(format!("no test network was left ({})", self.name));
                    return false;
                }
                [network] => {
                    let id = string(network, "id");
                    assert!(
                        !self.previous.contains(id),
                        "recreated ID existed before test"
                    );
                    self.fallback_id = Some(id.into());
                    self.owned_live(id);
                    self.owned = Some(id.into());
                    return true;
                }
                _ => panic!("cleanup could not identify exactly one recreated ID"),
            }
        }
        unreachable!()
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
        let id = string(&created, "resource_id").to_owned();
        let initial = self.owned_live(&id);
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
        let new_id = string(&recreated, "resource_id").to_owned();
        assert!(new_id != id, "recreated ID did not change");
        assert!(
            !self.previous.contains(&new_id),
            "recreated ID existed before test"
        );
        let recreated = self.owned_live(&new_id);
        fields(&recreated["settings"], &restored["settings"], READ_ONLY);
        self.report_policies(&before_aux[2]);
        check();
        self.write("networks_delete", json!({"target":new_id}), false);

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
        let updated = self.write(
            "networks_update",
            json!({"target":id,"settings":settings}),
            false,
        );
        require_update_readback(&updated, id);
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
        require_update_readback(&updated, id);
        let effects = updated["side_effects"]
            .as_array()
            .expect("missing side_effects");
        let paths: Vec<_> = effects
            .iter()
            .map(|effect| string(effect, "path"))
            .collect();
        assert!(paths.is_empty(), "VLAN update side effects: {paths:?}");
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
        let undone = self.write(
            "undo",
            json!({"target":string(&updated,"change_id")}),
            false,
        );
        require_update_readback(&undone, id);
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
        let interval = Duration::from_secs(3);
        let limit = Duration::from_secs(15);
        let started = Instant::now();
        let mut waited = Duration::ZERO;
        loop {
            let after_aux = self.aux();
            if before_aux == after_aux {
                return;
            }
            if started.elapsed().max(waited) >= limit {
                for (index, tool) in AUXILIARY.iter().enumerate() {
                    assert!(
                        before_aux[index] == after_aux[index],
                        "different names/count: {tool}"
                    );
                }
            }
            let delay = interval.min(limit.saturating_sub(started.elapsed().max(waited)));
            (self.wait)(delay);
            waited += delay;
        }
    }
}

fn require_update_readback(response: &Value, id: &str) {
    assert!(response["resource"]["id"] == id, "missing update read-back");
    assert!(
        response["warnings"].as_array().is_some_and(Vec::is_empty),
        "update returned warnings"
    );
}

fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\"'\"'"))
}

pub fn run_with<F: FnMut(&str, Value, Duration) -> Reply>(
    socket: &Path,
    call: F,
    interrupted: &AtomicBool,
    mut wait: impl FnMut(Duration),
    mut emit: impl FnMut(String),
) {
    let socket = std::path::absolute(socket).expect("resolve service socket path");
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
        fallback_id: None,
        previous: BTreeSet::new(),
        changes: BTreeSet::new(),
        last: WriteEnd::Never,
        interrupted,
        cleaning: false,
        wait: &mut wait,
    };
    let result = catch_unwind(AssertUnwindSafe(|| run.sequence(interrupted)));
    if let Err(error) = result {
        if !matches!(run.last, WriteEnd::Never)
            && catch_unwind(AssertUnwindSafe(|| run.cleanup(&mut emit))).is_err()
        {
            let target = run
                .owned
                .as_deref()
                .or(run.fallback_id.as_deref())
                .unwrap_or(&run.name);
            emit(format!(
                "cleanup failed for {}; remove with: netman --socket {} networks delete {}",
                run.name,
                shell_quote(&socket.to_string_lossy()),
                shell_quote(target)
            ));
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
                call: |tool: &str, _, _| {
                    if tool == "networks_show" {
                        Ok(json!({"id":"owned","name":actual}))
                    } else {
                        writes += 1;
                        Ok(json!({}))
                    }
                },
                name: run_name.into(),
                owned: Some("owned".into()),
                fallback_id: None,
                previous: BTreeSet::new(),
                changes: BTreeSet::new(),
                last: WriteEnd::Never,
                interrupted: &AtomicBool::new(false),
                cleaning: false,
                wait: &mut |_| {},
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
            call: |_: &str, _, _| {
                calls += 1;
                Ok(json!({}))
            },
            name: "netman-test-owned".into(),
            owned: Some("owned".into()),
            fallback_id: None,
            previous: BTreeSet::new(),
            changes: BTreeSet::new(),
            last: WriteEnd::Never,
            interrupted: &AtomicBool::new(false),
            cleaning: false,
            wait: &mut |_| {},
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
