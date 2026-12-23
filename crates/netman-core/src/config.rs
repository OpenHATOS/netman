use crate::error::{Error, Result};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
use url::Url;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub default_controller: Option<String>,
    pub controllers: BTreeMap<String, ControllerConfig>,
    pub telemetry: Option<TelemetryConfig>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerConfig {
    pub vendor: String,
    pub url: Url,
    #[serde(default = "default_site")]
    pub site: String,
    pub api_key_secret: String,
    pub ca_file: Option<PathBuf>,
    #[serde(default)]
    pub tls_insecure: bool,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    pub enabled: bool,
    pub endpoint: Url,
    pub stream: String,
    pub auth_header_secret: String,
}
fn default_site() -> String {
    "default".into()
}
fn valid_url(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https") && url.host_str().is_some()
}
/// Canonical controller base address, excluding query and fragment.
#[must_use]
pub fn controller_address(url: &Url) -> String {
    format!(
        "{}{}",
        url.origin().ascii_serialization(),
        url.path().trim_end_matches('/')
    )
}

impl ControllerConfig {
    /// Require encrypted transport for remote API credentials.
    /// # Errors
    /// Returns an error if the controller URL cannot safely carry credentials.
    pub fn validate_url(&self) -> Result<()> {
        if !self.url.username().is_empty() || self.url.password().is_some() {
            return Err(Error::Config(
                "controller URL must not contain credentials; use api_key_secret".into(),
            ));
        }
        if !valid_url(&self.url) {
            return Err(Error::Config(
                "controller URL must be HTTP or HTTPS with a host".into(),
            ));
        }
        let loopback = match self.url.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
            None => false,
        };
        if self.url.scheme() != "https" && !loopback {
            return Err(Error::Config(
                "controller URL must use HTTPS to protect the API key outside loopback".into(),
            ));
        }
        Ok(())
    }
}

impl Config {
    /// Parse and validate configuration.
    /// # Errors
    /// Returns an error for invalid configuration.
    pub fn parse(text: &str) -> Result<Self> {
        let c: Self = toml::from_str(text).map_err(|e: toml::de::Error| {
            let line = e.span().map_or(1, |span| {
                text.as_bytes()[..span.start.min(text.len())]
                    .split(|&byte| byte == b'\n')
                    .count()
            });
            // Report only schema field names. TOML diagnostics can contain the
            // rejected value, including an accidentally pasted credential.
            let fields = [
                "default_controller",
                "controllers",
                "telemetry",
                "vendor",
                "url",
                "site",
                "api_key_secret",
                "ca_file",
                "tls_insecure",
                "enabled",
                "endpoint",
                "stream",
                "auth_header_secret",
            ];
            let field_at_line = text
                .lines()
                .nth(line - 1)
                .and_then(|line| line.split_once('='))
                .map(|(key, _)| key.trim().trim_matches('"'));
            let missing = e
                .message()
                .strip_prefix("missing field `")
                .and_then(|field| field.strip_suffix('`'));
            let unknown = e
                .message()
                .strip_prefix("unknown field `")
                .and_then(|message| message.split_once('`').map(|(field, _)| field))
                .filter(|field| {
                    let mut chars = field.chars();
                    chars
                        .next()
                        .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_')
                        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
                });
            let field = fields
                .iter()
                .find(|field| Some(**field) == missing || Some(**field) == field_at_line)
                .copied()
                .or(unknown);
            let location = field.map_or_else(
                || format!("line {line}"),
                |field| format!("field {field} at line {line}"),
            );
            Error::Config(format!("invalid configuration at {location}"))
        })?;
        for controller in c.controllers.values() {
            controller.validate_url()?;
            if controller.ca_file.is_some() && controller.tls_insecure {
                return Err(Error::Config(
                    "ca_file and tls_insecure cannot both be set".into(),
                ));
            }
        }
        if let Some(telemetry) = &c.telemetry {
            if !telemetry.endpoint.username().is_empty() || telemetry.endpoint.password().is_some()
            {
                return Err(Error::Config(
                    "telemetry endpoint must not contain credentials; use auth_header_secret"
                        .into(),
                ));
            }
            if !valid_url(&telemetry.endpoint) {
                return Err(Error::Config(
                    "telemetry endpoint must be HTTP or HTTPS with a host".into(),
                ));
            }
        }
        Ok(c)
    }
    /// Read and parse configuration.
    /// # Errors
    /// Returns an error if the file cannot be read or is invalid.
    pub fn load(p: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(p).map_err(|e| Error::Config(e.to_string()))?;
        Self::parse(&text)
    }
    /// Select a controller by name or default.
    /// # Errors
    /// Returns an error when no unambiguous selection exists.
    pub fn controller(&self, name: Option<&str>) -> Result<(&str, &ControllerConfig)> {
        let selected = name
            .or(self.default_controller.as_deref())
            .or_else(|| {
                if self.controllers.len() == 1 {
                    self.controllers.keys().next().map(String::as_str)
                } else {
                    None
                }
            })
            .ok_or_else(|| Error::Config("no default controller selected".into()))?;
        self.controllers
            .get_key_value(selected)
            .map(|(k, v)| (k.as_str(), v))
            .ok_or_else(|| {
                Error::Config(format!(
                    "unknown controller {selected}; known controllers: {}",
                    self.controllers
                        .keys()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
            })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const SAMPLE: &str = r#"default_controller = "home"

[controllers.home]
vendor = "unifi"
url = "https://example.invalid"
site = "default"
api_key_secret = "home-api-key"
# ca_file = "/path/to/controller-ca.pem"
# tls_insecure = true

[telemetry]
enabled = true
endpoint = "https://telemetry.example.invalid/api/default"
stream = "netman"
auth_header_secret = "otlp-auth"
"#;
    #[test]
    fn controller_http_is_only_for_loopback() {
        for host in ["127.0.0.1", "127.9.8.7", "[::1]", "localhost"] {
            assert!(
                Config::parse(
                    &SAMPLE.replace("https://example.invalid", &format!("http://{host}"))
                )
                .is_ok()
            );
        }
        for host in ["example.invalid", "192.0.2.1", "localhost.example.invalid"] {
            let error = Config::parse(
                &SAMPLE.replace("https://example.invalid", &format!("http://{host}")),
            )
            .unwrap_err();
            assert!(error.to_string().contains("URL"));
            assert!(error.to_string().contains("HTTPS"));
        }
    }

    #[test]
    fn validation_and_defaults() {
        let no_site = SAMPLE.replace("site = \"default\"\n", "");
        assert_eq!(
            Config::parse(&no_site)
                .unwrap()
                .controller(None)
                .unwrap()
                .1
                .site,
            "default"
        );
        let bad_url = SAMPLE.replace("https://example.invalid", "ftp://example.invalid");
        assert!(Config::parse(&bad_url).is_err());
        let bad_endpoint = SAMPLE.replace(
            "https://telemetry.example.invalid/api/default",
            "file:///tmp/test",
        );
        assert!(Config::parse(&bad_endpoint).is_err());
        let bad_tls = SAMPLE
            .replace(
                "# ca_file = \"/path/to/controller-ca.pem\"",
                "ca_file = \"/tmp/ca\"",
            )
            .replace("# tls_insecure = true", "tls_insecure = true");
        assert!(Config::parse(&bad_tls).is_err());
    }
    #[test]
    fn url_credentials_are_rejected_without_echoing_them() {
        for (url, field, secret) in [
            (
                "https://example.invalid",
                "controller URL",
                "api_key_secret",
            ),
            (
                "https://telemetry.example.invalid/api/default",
                "telemetry endpoint",
                "auth_header_secret",
            ),
        ] {
            for userinfo in [
                "invented-user",
                ":invented-password",
                "invented-user:invented-password",
            ] {
                let replacement = url.replace("https://", &format!("https://{userinfo}@"));
                let error = Config::parse(&SAMPLE.replace(url, &replacement))
                    .unwrap_err()
                    .to_string();
                assert!(error.contains(field));
                assert!(error.contains(secret));
                assert!(!error.contains("invented-user"));
                assert!(!error.contains("invented-password"));
                assert!(!error.contains(url));
            }
        }
    }
    #[test]
    fn config_errors_name_fields() {
        for (text, field) in [
            (
                SAMPLE.replace("enabled = true", "enabled = \"invented-value\""),
                "enabled",
            ),
            (SAMPLE.replace("vendor = \"unifi\"\n", ""), "vendor"),
            (SAMPLE.replace("https://example.invalid", "invalid"), "url"),
        ] {
            let message = Config::parse(&text).unwrap_err().to_string();
            assert!(message.contains(field), "{message}");
            assert!(!message.contains("invented-value"));
        }
    }
    #[test]
    fn invalid_values_are_not_echoed() {
        let text = SAMPLE.replace("enabled = true", "enabled = \"invented-secret\"");
        assert!(
            !Config::parse(&text)
                .unwrap_err()
                .to_string()
                .contains("invented-secret")
        );
    }
    #[test]
    fn sample_config_parses() {
        let c = Config::parse(SAMPLE).unwrap();
        let (name, home) = c.controller(None).unwrap();
        assert_eq!(
            (name, home.vendor.as_str(), home.site.as_str()),
            ("home", "unifi", "default")
        );
        assert!(!home.tls_insecure);
    }
    #[test]
    fn unknown_keys_are_rejected() {
        let s = SAMPLE.replace("[telemetry]", "api_key = \"x\"\n[telemetry]");
        let message = Config::parse(&s).unwrap_err().to_string();
        assert!(
            message.contains("line") && message.contains("api_key"),
            "{message}"
        );
    }
    #[test]
    fn unknown_controller_lists_known_ones() {
        let c = Config::parse(SAMPLE).unwrap();
        let e = c.controller(Some("lab")).unwrap_err().to_string();
        assert!(e.contains("lab") && e.contains("home"));
    }
    #[test]
    fn single_controller_needs_no_default() {
        let c = Config::parse(&SAMPLE.replace("default_controller = \"home\"", "")).unwrap();
        assert!(c.controller(None).is_ok());
    }
    #[test]
    fn secret_references_are_parsed() {
        let c = Config::parse(SAMPLE).unwrap();
        assert_eq!(c.controller(None).unwrap().1.api_key_secret, "home-api-key");
        assert_eq!(c.telemetry.unwrap().auth_header_secret, "otlp-auth");
    }
}

#[cfg(test)]
mod address_regression {
    use super::*;

    #[test]
    fn controller_address_keeps_base_path() {
        let address = |s: &str| controller_address(&Url::parse(s).unwrap());
        assert_eq!(address("https://h/a/?q=x#f"), "https://h/a");
        assert_ne!(address("https://h/a"), address("https://h/b"));
        assert_eq!(address("https://h"), address("https://h/"));
    }
}
