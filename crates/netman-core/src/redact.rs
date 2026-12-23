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

#[derive(Default)]
pub(crate) struct Secrets {
    pub(crate) long: Vec<String>,
    pub(crate) short: Vec<String>,
}

impl Secrets {
    pub(crate) fn collect(&mut self, value: &Value, schema: &KindSchema) {
        self.collect_value(value, schema, false);
    }

    fn collect_value(&mut self, value: &Value, schema: &KindSchema, secret: bool) {
        match value {
            Value::Object(map) => {
                for (key, value) in map {
                    self.collect_value(value, schema, secret || matches(schema.secret, key));
                }
            }
            Value::Array(items) => {
                for value in items {
                    self.collect_value(value, schema, secret);
                }
            }
            Value::String(value) if secret && !value.is_empty() && value != REDACTED => {
                let list = if value.chars().count() < 6 {
                    &mut self.short
                } else {
                    &mut self.long
                };
                if !list.contains(value) {
                    list.push(value.clone());
                    list.sort_by_key(|s| std::cmp::Reverse(s.len()));
                }
            }
            _ => {}
        }
    }

    pub(crate) fn collect_resource(
        &mut self,
        resource: &crate::model::Resource,
        schema: &KindSchema,
    ) {
        self.collect(&Value::Object(resource.settings.clone()), schema);
        if let Some(official) = &resource.official {
            self.collect(&Value::Object(official.clone()), schema);
        }
    }

    pub(crate) fn collect_changes(&mut self, changes: &[FieldChange], schema: &KindSchema) {
        for change in changes {
            for value in [&change.before, &change.after].into_iter().flatten() {
                self.collect_value(value, schema, matches(schema.secret, &change.path));
            }
        }
    }

    pub(crate) fn scrub(&self, text: &str) -> String {
        let mut output = text.to_owned();
        // A replacement can produce another secret containing the redaction marker.
        // Each pass consumes unredacted text or combines overlapping markers.
        while let Some(scrubbed) = self.scrub_once(&output) {
            output = scrubbed;
        }
        output
    }

    fn scrub_once(&self, text: &str) -> Option<String> {
        // Select secret matches longest first, using the original word boundaries.
        // A match wholly inside a redaction marker is already hidden.
        let markers: Vec<_> = text
            .match_indices(REDACTED)
            .map(|(start, value)| (start, start + value.len()))
            .collect();
        let mut spans = Vec::new();
        for secret in self.long.iter().chain(&self.short) {
            for (start, value) in text.match_indices(secret) {
                let end = start + value.len();
                if (secret.chars().count() >= 6 || whole_word(text, start, value.len()))
                    && !markers.iter().any(|&(a, b)| a <= start && end <= b)
                    && !spans.iter().any(|&(a, b)| a < end && start < b)
                {
                    spans.push((start, end));
                }
            }
        }
        if spans.is_empty() {
            return None;
        }
        spans.extend(markers);
        spans.sort_unstable();
        let mut output = String::new();
        let mut offset = 0;
        for (start, end) in spans {
            // Preserve a complete marker when a secret overlaps part of it.
            if start < offset {
                offset = offset.max(end);
                continue;
            }
            output.push_str(&text[offset..start]);
            output.push_str(REDACTED);
            offset = end;
        }
        output.push_str(&text[offset..]);
        Some(output)
    }

    pub(crate) fn settings(&self, settings: &Settings, schema: &KindSchema) -> Settings {
        self.value(Value::Object(without_volatile(settings, schema)), schema)
            .as_object()
            .unwrap()
            .clone()
    }

    pub(crate) fn value(&self, value: Value, schema: &KindSchema) -> Value {
        match value {
            Value::Object(map) => Value::Object(
                map.into_iter()
                    .map(|(key, value)| {
                        let value = if matches(schema.secret, &key) {
                            Value::String(REDACTED.into())
                        } else {
                            self.value(value, schema)
                        };
                        (key, value)
                    })
                    .collect(),
            ),
            Value::Array(items) => {
                Value::Array(items.into_iter().map(|v| self.value(v, schema)).collect())
            }
            Value::String(text) => Value::String(self.scrub(&text)),
            value => value,
        }
    }

    pub(crate) fn changes(&self, fields: &[FieldChange], schema: &KindSchema) -> Vec<FieldChange> {
        changes(fields, schema)
            .into_iter()
            .map(|mut change| {
                change.before = change.before.map(|v| self.value(v, schema));
                change.after = change.after.map(|v| self.value(v, schema));
                change
            })
            .collect()
    }
}

pub(crate) fn whole_word(text: &str, start: usize, len: usize) -> bool {
    let word = |ch: char| ch.is_alphanumeric() || ch == '_';
    !text[..start].chars().next_back().is_some_and(word)
        && !text[start + len..].chars().next().is_some_and(word)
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
    fn marker_inside_secret_is_scrubbed() {
        let mut secrets = Secrets::default();
        let invented = ["alpha", REDACTED, "omega"].concat();
        let word = ["red", "acted"].concat();
        secrets.collect(&json!({"x_one": invented, "x_two": word}), &schema());
        let output = secrets.scrub(&format!("{invented} {word} {REDACTED}"));
        assert_eq!(output, "[redacted] [redacted] [redacted]");
        assert_eq!(secrets.scrub(&output), output);
        let another = ["OTHER", "-invented"].concat();
        secrets.collect(&json!({"x_three": another}), &schema());
        let output = secrets.scrub(&format!("alpha{another}omega"));
        assert_eq!(output, REDACTED);
        assert_eq!(secrets.scrub(&output), output);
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
