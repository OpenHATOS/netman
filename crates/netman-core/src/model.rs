use serde::{Deserialize, Serialize};
use std::str::FromStr;

pub type Settings = serde_json::Map<String, serde_json::Value>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Devices,
    Ports,
    Clients,
    Networks,
    Wifi,
    Dns,
    Reservations,
    PortForwards,
    FirewallPolicies,
    FirewallZones,
    AclRules,
}
impl Kind {
    pub const ALL: &[Self] = &[
        Self::Devices,
        Self::Ports,
        Self::Clients,
        Self::Networks,
        Self::Wifi,
        Self::Dns,
        Self::Reservations,
        Self::PortForwards,
        Self::FirewallPolicies,
        Self::FirewallZones,
        Self::AclRules,
    ];
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Devices => "devices",
            Self::Ports => "ports",
            Self::Clients => "clients",
            Self::Networks => "networks",
            Self::Wifi => "wifi",
            Self::Dns => "dns",
            Self::Reservations => "reservations",
            Self::PortForwards => "port-forwards",
            Self::FirewallPolicies => "firewall-policies",
            Self::FirewallZones => "firewall-zones",
            Self::AclRules => "acl-rules",
        }
    }
}
impl FromStr for Kind {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|kind| kind.as_str() == s)
            .ok_or_else(|| format!("unknown resource kind: {s}"))
    }
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Resource {
    pub kind: Kind,
    pub id: String,
    pub name: String,
    pub settings: Settings,
    pub official: Option<Settings>,
}
impl std::fmt::Debug for Resource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resource")
            .field("kind", &self.kind)
            .field("id", &self.id)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}
pub struct KindSchema {
    pub read_only: &'static [&'static str],
    pub volatile: &'static [&'static str],
    pub secret: &'static [&'static str],
    pub harmless: &'static [&'static str],
}
#[must_use]
pub fn matches(patterns: &[&str], key: &str) -> bool {
    patterns.iter().any(|pattern| {
        pattern
            .strip_suffix('*')
            .map_or(*pattern == key, |prefix| key.starts_with(prefix))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_match_exact_prefix_and_wildcard() {
        assert!(matches(&["name"], "name"));
        assert!(!matches(&["name"], "names"));
        assert!(matches(&["stat_*"], "stat_rx"));
        assert!(matches(&["stat_*"], "stat_"));
        assert!(!matches(&["stat_*"], "x_stat_rx"));
        assert!(matches(&["*"], "anything"));
        assert!(matches(&["*"], ""));
        assert!(!matches(&[], "name"));
    }

    #[test]
    fn kinds_round_trip() {
        for &kind in Kind::ALL {
            let name = kind.as_str();
            assert_eq!(name.parse::<Kind>().unwrap(), kind);
            let serialized = serde_json::to_value(kind).unwrap();
            assert_eq!(serialized, name);
            assert_eq!(serde_json::from_value::<Kind>(serialized).unwrap(), kind);
        }
    }

    #[test]
    fn kind_error_names_rejected_value() {
        assert!(
            "unknown-kind"
                .parse::<Kind>()
                .unwrap_err()
                .contains("unknown-kind")
        );
    }
}
