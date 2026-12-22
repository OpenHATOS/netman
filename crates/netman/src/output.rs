use crate::client::Failure;
use serde_json::{Value, json};
use std::io::{self, Write};

pub(crate) fn clean(text: &str) -> String {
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
    result
}
fn sanitized(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(clean(text)),
        Value::Array(items) => Value::Array(items.iter().map(sanitized).collect()),
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(k, v)| (clean(k), sanitized(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn cell(value: &Value) -> String {
    match value {
        Value::String(s) => clean(s),
        Value::Null => String::new(),
        _ => sanitized(value).to_string(),
    }
}

fn list_columns(group: &str) -> &[&str] {
    match group {
        "networks" => &["purpose", "vlan", "ip_subnet", "enabled"],
        "wifi" => &["enabled", "security", "wpa_mode"],
        "devices" => &["model", "ip", "version"],
        "ports" => &["up", "speed", "poe_enable"],
        "clients" => &["ip", "network", "is_wired"],
        "reservations" => &["fixed_ip"],
        "port-forwards" => &["enabled", "proto", "dst_port", "fwd", "fwd_port"],
        "dns" => &["type", "enabled"],
        "firewall-policies" | "firewall-zones" | "acl-rules" => &["enabled", "action", "type"],
        _ => &[],
    }
}

fn scalar(value: &Value) -> bool {
    value.is_string() || value.is_number() || value.is_boolean()
}

fn list_value<'a>(item: &'a Value, group: &str, key: &str) -> Option<&'a Value> {
    let value = if group == "changes" {
        match key {
            "time" => item.get("created_at"),
            "action" | "kind" | "name" => item["new"].get(key),
            "outcome" => item["finish"].get(key),
            _ => item.get(key),
        }
    } else {
        item.get(key).or_else(|| item["settings"].get(key))
    };
    value.filter(|v| scalar(v))
}

fn table(items: &[Value], group: &str) -> String {
    if items.iter().all(Value::is_string) {
        return items.iter().map(cell).collect::<Vec<_>>().join("\n");
    }
    let mut columns = match group {
        "changes" => vec!["id", "time", "action", "kind", "name", "outcome"],
        "key" => vec!["serial", "slot", "label"],
        _ => {
            let mut columns = vec!["id", "name"];
            columns.extend(list_columns(group));
            columns
        }
    };
    columns.retain(|key| {
        items
            .iter()
            .any(|item| list_value(item, group, key).is_some())
    });
    if columns.is_empty() {
        return String::new();
    }
    let mut rows = vec![
        columns
            .iter()
            .map(|key| (*key).to_owned())
            .collect::<Vec<_>>(),
    ];
    for item in items {
        rows.push(
            columns
                .iter()
                .map(|key| {
                    let Some(value) = list_value(item, group, key) else {
                        return String::new();
                    };
                    if group == "changes"
                        && *key == "id"
                        && let Some(id) = value.as_i64()
                    {
                        return netman_core::store::format_id(id);
                    }
                    cell(value)
                })
                .collect(),
        );
    }
    let widths: Vec<_> = (0..columns.len())
        .map(|i| {
            rows.iter()
                .map(|row| row[i].chars().count())
                .max()
                .unwrap_or(0)
        })
        .collect();
    rows.iter()
        .map(|row| {
            row.iter()
                .enumerate()
                .map(|(i, value)| {
                    if i + 1 == row.len() {
                        value.clone()
                    } else {
                        format!("{value:width$}", width = widths[i])
                    }
                })
                .collect::<Vec<_>>()
                .join("  ")
                .trim_end()
                .to_owned()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn result(
    value: &Value,
    json_output: bool,
    config: bool,
    list_group: Option<&str>,
) -> io::Result<()> {
    let text = if json_output {
        value.to_string()
    } else if config {
        value.as_str().unwrap_or_default().trim_end().to_owned()
    } else if let Some(group) = list_group
        && let Some(items) = value
            .get("items")
            .and_then(Value::as_array)
            .or_else(|| value.as_array())
    {
        table(items, group)
    } else if let Some(fields) = value.as_object() {
        fields
            .iter()
            .map(|(k, v)| format!("{}: {}", clean(k), cell(v)))
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        cell(value)
    };
    if text.is_empty() {
        return Ok(());
    }
    match writeln!(io::stdout().lock(), "{text}") {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => result,
    }
}

pub fn error(failure: &Failure, json_output: bool) {
    let text = if json_output {
        json!({"error":{"code":failure.code,"message":failure.message,"details":failure.details}})
            .to_string()
    } else {
        let mut message = clean(&failure.message);
        if !failure.details.is_null() {
            message.push('\n');
            message.push_str(&cell(&failure.details));
        }
        message
    };
    let _ = writeln!(io::stderr().lock(), "{text}");
}
