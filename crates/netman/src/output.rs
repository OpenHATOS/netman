use crate::client::Failure;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io::{self, Write},
};

fn clean(text: &str) -> String {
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
            c if !c.is_control() => result.push(c),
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

fn table(items: &[Value]) -> String {
    let mut columns = BTreeSet::new();
    let rows: Vec<_> = items
        .iter()
        .map(|item| {
            let mut row = item.as_object().cloned().unwrap_or_default();
            if let Some(Value::Object(settings)) = row.remove("settings") {
                for (key, value) in settings {
                    row.entry(key).or_insert(value);
                }
            }
            row.remove("official");
            columns.extend(row.keys().cloned());
            row
        })
        .collect();
    if columns.is_empty() {
        return items.iter().map(cell).collect::<Vec<_>>().join("\n");
    }
    let mut keys = Vec::new();
    for key in ["id", "name", "vlan"] {
        if columns.remove(key) {
            keys.push(key.to_owned());
        }
    }
    keys.extend(columns);
    let mut lines = vec![keys.iter().map(|k| clean(k)).collect::<Vec<_>>().join("\t")];
    for row in rows {
        lines.push(
            keys.iter()
                .map(|k| row.get(k).map_or_else(String::new, cell))
                .collect::<Vec<_>>()
                .join("\t"),
        );
    }
    lines.join("\n")
}

pub fn result(value: &Value, json_output: bool, config: bool) -> io::Result<()> {
    let text = if json_output {
        value.to_string()
    } else if config {
        value.as_str().unwrap_or_default().trim_end().to_owned()
    } else if let Some(items) = value
        .get("items")
        .and_then(Value::as_array)
        .or_else(|| value.as_array())
    {
        table(items)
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
        if failure.exit_code == 7 {
            message.push_str("\nPlease plug in an enrolled YubiKey.");
        }
        message
    };
    let _ = writeln!(io::stderr().lock(), "{text}");
}
