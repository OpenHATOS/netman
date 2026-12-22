use crate::diff::FieldChange;
use crate::model::{KindSchema, Settings, matches};
use serde_json::Value;

pub const REDACTED: &str = "[redacted]";
pub const SECRET_KEYS: &[&str] = &[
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
];

fn value(v: &Value, schema: &KindSchema) -> Value {
    match v {
        Value::Object(map) => Value::Object(settings(map, schema)),
        Value::Array(items) => Value::Array(items.iter().map(|v| value(v, schema)).collect()),
        _ => v.clone(),
    }
}
#[must_use]
pub fn settings(s: &Settings, schema: &KindSchema) -> Settings {
    s.iter()
        .map(|(key, v)| {
            (
                key.clone(),
                if matches(schema.secret, key) {
                    Value::String(REDACTED.into())
                } else {
                    value(v, schema)
                },
            )
        })
        .collect()
}
pub(crate) fn without_volatile_value(v: &Value, schema: &KindSchema) -> Value {
    match v {
        Value::Object(map) => Value::Object(without_volatile(map, schema)),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|v| without_volatile_value(v, schema))
                .collect(),
        ),
        _ => v.clone(),
    }
}

#[must_use]
pub fn without_volatile(s: &Settings, schema: &KindSchema) -> Settings {
    s.iter()
        .filter(|(key, _)| !matches(schema.volatile, key))
        .map(|(key, v)| (key.clone(), without_volatile_value(v, schema)))
        .collect()
}

#[must_use]
pub fn changes(c: &[FieldChange], schema: &KindSchema) -> Vec<FieldChange> {
    c.iter()
        .filter(|change| !matches(schema.volatile, &change.path))
        .map(|change| {
            let redact = |v: &Value| {
                if matches(schema.secret, &change.path) {
                    Value::String(REDACTED.into())
                } else {
                    without_volatile_value(&value(v, schema), schema)
                }
            };
            FieldChange {
                path: change.path.clone(),
                before: change.before.as_ref().map(redact),
                after: change.after.as_ref().map(redact),
            }
        })
        .collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn schema() -> crate::model::KindSchema {
        crate::model::KindSchema {
            read_only: &[],
            volatile: &[],
            secret: &["x_*"],
            harmless: &[],
        }
    }
    #[test]
    fn secrets_are_hidden_at_any_depth() {
        let input = json!({"x_pass":"p","list":[{"x_key":"k","n":1}]})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(
            settings(&input, &schema()),
            json!({"x_pass":"[redacted]","list":[{"x_key":"[redacted]","n":1}]})
                .as_object()
                .unwrap()
                .clone()
        );
    }
    #[test]
    fn hidden_changes_still_show_as_changed() {
        let before = json!({"x_pass":"a"}).as_object().unwrap().clone();
        let after = json!({"x_pass":"b"}).as_object().unwrap().clone();
        let result = changes(&crate::diff::diff(&before, &after, &schema()), &schema());
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].before, Some(json!("[redacted]")));
        assert_eq!(result[0].after, Some(json!("[redacted]")));
    }
    #[test]
    fn volatile_keys_are_removed_at_every_depth() {
        let schema = KindSchema {
            volatile: &["stat_*"],
            ..schema()
        };
        let input =
            json!({"stat_rx":1,"nested":{"stat_rx":2,"keep":3},"array":[[{"stat_tx":4,"keep":5}]]});
        let expected = json!({"nested":{"keep":3},"array":[[{"keep":5}]]});
        assert_eq!(
            without_volatile(input.as_object().unwrap(), &schema),
            *expected.as_object().unwrap()
        );
    }
}
