use crate::model::Kind;
use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpClass {
    Read,
    Config,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputType {
    Text,
    Int,
    Bool,
    Object,
}

pub struct Input {
    pub name: &'static str,
    pub ty: InputType,
    pub required: bool,
    pub help: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    List,
    Show,
    Create,
    Update,
    Delete,
    ChangeList,
    ChangeShow,
    Undo,
    ConfigCheck,
}

pub struct Operation {
    pub group: &'static str,
    pub verb: Verb,
    pub class: OpClass,
    pub kind: Option<Kind>,
    pub description: &'static str,
    pub inputs: &'static [Input],
}

impl Operation {
    #[must_use]
    pub fn tool_name(&self) -> String {
        self.cli_path().join("_").replace('-', "_")
    }

    #[must_use]
    pub fn cli_path(&self) -> Vec<&'static str> {
        let mut path: Vec<_> = self.group.split_whitespace().collect();
        match self.verb {
            Verb::List | Verb::ChangeList => path.push("list"),
            Verb::Show | Verb::ChangeShow => path.push("show"),
            Verb::Create => path.push("create"),
            Verb::Update => path.push("update"),
            Verb::Delete => path.push("delete"),
            Verb::ConfigCheck => path.push("check"),
            Verb::Undo => {}
        }
        path
    }

    #[must_use]
    pub fn input_schema(&self) -> Value {
        let mut properties = serde_json::Map::new();
        let mut required = Vec::new();
        for input in self.inputs {
            let ty = match input.ty {
                InputType::Text => "string",
                InputType::Int => "integer",
                InputType::Bool => "boolean",
                InputType::Object => "object",
            };
            properties.insert(
                input.name.into(),
                json!({"type":ty,"description":input.help}),
            );
            if input.required {
                required.push(input.name);
            }
        }
        if self.class == OpClass::Config {
            properties.insert("dry_run".into(), json!({"type":"boolean"}));
            properties.insert("force".into(), json!({"type":"boolean","description":"Accept connection guard risks or override an earlier change still settling or unreadable"}));
            properties.insert("reason".into(), json!({"type":"string"}));
        }
        if self.verb == Verb::Undo {
            properties.insert("overwrite".into(), json!({"type":"boolean"}));
        }
        json!({"type":"object","properties":properties,"required":required,"additionalProperties":false})
    }
}

const fn input(name: &'static str, ty: InputType, required: bool, help: &'static str) -> Input {
    Input {
        name,
        ty,
        required,
        help,
    }
}
const TARGET: Input = input("target", InputType::Text, true, "Resource ID or exact name");
const CHANGE_TARGET: Input = input("target", InputType::Text, true, "Change ID");

macro_rules! network_inputs {
    ($required:expr, $($extra:expr),*) => {
        &[
            $($extra,)*
            input("name", InputType::Text, $required, "Network name"),
            input("vlan", InputType::Int, false, "VLAN ID"),
            input("subnet", InputType::Text, false, "gateway address and prefix, such as 192.168.50.1/24"),
            input("dhcp", InputType::Bool, false, "Enable DHCP"),
            input("dhcp_start", InputType::Text, false, "DHCP range start"),
            input("dhcp_stop", InputType::Text, false, "DHCP range end"),
            input("enabled", InputType::Bool, false, "Enable network"),
            input("settings", InputType::Object, false, "Other vendor settings"),
        ]
    };
}
const fn operation(
    group: &'static str,
    verb: Verb,
    class: OpClass,
    kind: Option<Kind>,
    description: &'static str,
    inputs: &'static [Input],
) -> Operation {
    Operation {
        group,
        verb,
        class,
        kind,
        description,
        inputs,
    }
}

macro_rules! catalog {
    ($($group:literal => $kind:ident),+ $(,)?) => {
        &[
            $(
                operation($group, Verb::List, OpClass::Read, Some(Kind::$kind), concat!("List ", $group), &[]),
                operation($group, Verb::Show, OpClass::Read, Some(Kind::$kind), concat!("Show ", $group), &[TARGET]),
            )+
            operation("networks", Verb::Create, OpClass::Config, Some(Kind::Networks), "Create network", network_inputs!(true,)),
            operation("networks", Verb::Update, OpClass::Config, Some(Kind::Networks), "Update network", network_inputs!(false, TARGET)),
            operation("networks", Verb::Delete, OpClass::Config, Some(Kind::Networks), "Delete network", &[TARGET]),
            operation("changes", Verb::ChangeList, OpClass::Read, None, "List the 100 most recent changes in the selected controller and site", &[]),
            operation("changes", Verb::ChangeShow, OpClass::Read, None, "Show change", &[CHANGE_TARGET]),
            operation("undo", Verb::Undo, OpClass::Config, None, "Undo change", &[CHANGE_TARGET]),
            operation("config", Verb::ConfigCheck, OpClass::Read, None, "Check controller configuration", &[]),
        ]
    };
}

pub static OPS: &[Operation] = catalog! {
    "devices" => Devices,
    "ports" => Ports,
    "clients" => Clients,
    "networks" => Networks,
    "wifi" => Wifi,
    "dns" => Dns,
    "reservations" => Reservations,
    "port-forwards" => PortForwards,
    "unifi firewall-policies" => FirewallPolicies,
    "unifi firewall-zones" => FirewallZones,
    "unifi acl-rules" => AclRules,
};

#[must_use]
pub fn find(tool_name: &str) -> Option<&'static Operation> {
    OPS.iter().find(|op| op.tool_name() == tool_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_names_are_unique_and_valid() {
        let mut names = std::collections::HashSet::new();
        for op in OPS {
            let name = op.tool_name();
            assert!((1..=64).contains(&name.len()));
            assert!(name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
            assert!(names.insert(name));
        }
    }

    #[test]
    fn names_follow_the_group() {
        let op = find("unifi_firewall_policies_list").unwrap();
        assert_eq!(op.group, "unifi firewall-policies");
        assert_eq!(op.verb, Verb::List);
        assert_eq!(op.tool_name(), "unifi_firewall_policies_list");
        assert_eq!(op.cli_path(), ["unifi", "firewall-policies", "list"]);
    }

    #[test]
    fn every_kind_has_list_and_show() {
        for &kind in Kind::ALL {
            for verb in [Verb::List, Verb::Show] {
                assert_eq!(
                    OPS.iter()
                        .filter(|op| op.kind == Some(kind) && op.verb == verb)
                        .count(),
                    1
                );
            }
        }
    }

    #[test]
    fn only_networks_can_be_written_in_this_release() {
        let names: Vec<_> = OPS
            .iter()
            .filter(|op| op.class == OpClass::Config)
            .map(Operation::tool_name)
            .collect();
        assert_eq!(names.len(), 4);
        for name in [
            "networks_create",
            "networks_update",
            "networks_delete",
            "undo",
        ] {
            assert!(names.iter().any(|n| n == name));
        }
    }
}
