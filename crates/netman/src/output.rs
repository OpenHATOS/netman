use crate::client::Failure;
use serde_json::{Value, json};
use std::io::{self, Write};

pub(crate) use netman_core::text::clean;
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

fn field_change(change: &Value) -> String {
    let path = change["path"].as_str().unwrap_or_default();
    let secret = netman_core::model::matches(netman_core::redact::SECRET_KEYS, path);
    let display = |key: &str| {
        if secret {
            netman_core::redact::REDACTED.to_owned()
        } else if change[key].is_null() {
            "(absent)".into()
        } else {
            cell(&change[key])
        }
    };
    format!(
        "{}: {} → {}",
        clean(path),
        display("before"),
        display("after")
    )
}

fn diagnostic(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        other => other,
    }
}

fn change_text(value: &Value) -> io::Result<String> {
    let status = value["status"].as_str().unwrap_or_default();
    let changes = value["changes"].as_array().map_or(&[][..], Vec::as_slice);
    let name = value["resource"]["name"].as_str().or_else(|| {
        changes
            .iter()
            .find(|change| change["path"] == "name")
            .and_then(|change| {
                change["after"]
                    .as_str()
                    .or_else(|| change["before"].as_str())
            })
    });
    let group = value["group"].as_str().unwrap_or_default();
    let target = name.map_or_else(
        || clean(group),
        |name| format!("{}/{}", clean(group), clean(name)),
    );
    let label = match status {
        "changed" => "changed",
        "dry_run" => "dry run",
        "state_updated" => "state updated",
        _ => "no change",
    };
    let mut lines = Vec::new();
    if changes.is_empty() {
        lines.push(format!("{label}  {target}").trim_end().to_owned());
    } else {
        for change in changes {
            lines.push(format!("{label}  {target}  {}", field_change(change)));
        }
    }
    if value["resource"].is_null()
        && changes.iter().any(|change| {
            change["path"] == "name" && change["before"].is_null() && change["after"].is_string()
        })
        && let Some(id) = value["resource_id"].as_str()
    {
        lines.push(format!("resource {}", clean(id)));
    }
    if let Some(message) = value["message"].as_str() {
        lines.push(clean(message));
    }
    if let Some(id) = value["change_id"].as_str() {
        lines.push(format!("logged   {}", clean(id)));
    }
    let mut stderr = io::stderr().lock();
    if let Some(warnings) = value["warnings"].as_array() {
        for warning in warnings {
            diagnostic(writeln!(stderr, "warning: {}", cell(warning)))?;
        }
    }
    for line in effect_lines(value) {
        diagnostic(writeln!(stderr, "{line}"))?;
    }
    Ok(lines.join("\n"))
}

/// Differences beyond the request, one line each; empty when there are none.
fn effect_lines(value: &Value) -> Vec<String> {
    [
        ("side_effects", "side effect"),
        ("official_changes", "official record difference"),
    ]
    .into_iter()
    .flat_map(|(field, label)| {
        value[field]
            .as_array()
            .into_iter()
            .flatten()
            .map(move |effect| format!("{label}: {}", field_change(effect)))
    })
    .collect()
}

pub fn result(
    value: &Value,
    json_output: bool,
    config: bool,
    list_group: Option<&str>,
) -> io::Result<()> {
    let text = if json_output {
        value.to_string()
    } else if value.get("change_id").is_some() && value.get("status").is_some() {
        change_text(value)?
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
        if failure.details.get("advice").is_some() {
            if let Some(warnings) = failure.details["warnings"].as_array() {
                for warning in warnings {
                    message.push_str("\nwarning: ");
                    message.push_str(&cell(warning));
                }
            }
        } else if !failure.details.is_null() {
            message.push('\n');
            message.push_str(&cell(&failure.details));
        }
        message
    };
    let _ = writeln!(io::stderr().lock(), "{text}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effects_and_official_differences_are_labelled() {
        let change = json!([{"path":"vlan","before":20,"after":30}]);
        let shown = field_change(&change[0]);
        assert_eq!(
            effect_lines(&json!({"side_effects":change,"official_changes":change})),
            [
                format!("side effect: {shown}"),
                format!("official record difference: {shown}")
            ]
        );
        assert_eq!(
            effect_lines(&json!({"side_effects":[],"official_changes":[]})),
            Vec::<String>::new()
        );
    }

    #[test]
    fn missing_create_resource_prints_id() {
        let mut value = json!({"status":"changed","group":"networks","resource":null,"resource_id":"invented-id","changes":[{"path":"name","before":null,"after":"Mock network"}]});
        assert!(
            change_text(&value)
                .unwrap()
                .lines()
                .any(|line| line == "resource invented-id")
        );
        value["changes"] = json!([{"path":"vlan","before":20,"after":30}]);
        assert!(
            !change_text(&value)
                .unwrap()
                .contains("resource invented-id")
        );
    }
}
