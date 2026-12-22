use crate::model::{KindSchema, Settings, matches};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FieldChange {
    pub path: String,
    pub before: Option<Value>,
    pub after: Option<Value>,
}
#[must_use]
pub fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(n), Value::String(s)) | (Value::String(s), Value::Number(n)) => {
            n.to_string() == *s
        }
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(a, b))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(k, v)| b.get(k).is_some_and(|other| same(v, other)))
        }
        _ => a == b,
    }
}
#[must_use]
pub fn diff(before: &Settings, after: &Settings, schema: &KindSchema) -> Vec<FieldChange> {
    let keys: BTreeSet<_> = before.keys().chain(after.keys()).collect();
    keys.into_iter()
        .filter_map(|key| {
            if matches(schema.volatile, key) {
                return None;
            }
            let a = before.get(key);
            let b = after.get(key);
            if matches!((a,b), (Some(a),Some(b)) if same(a,b)) {
                return None;
            }
            Some(FieldChange {
                path: key.clone(),
                before: a.cloned(),
                after: b.cloned(),
            })
        })
        .collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn numbers_and_numeric_strings_are_the_same() {
        assert!(same(&json!(20), &json!("20")));
        assert!(same(&json!([1, "2"]), &json!(["1", 2])));
        assert!(!same(&json!("020"), &json!(20)));
        assert!(!same(&json!(true), &json!("true")));
        assert!(!same(&json!(null), &json!("")));
    }
    #[test]
    fn diff_reports_changed_added_and_removed_keys_sorted() {
        let before = json!({"a":1,"b":2,"d":4}).as_object().unwrap().clone();
        let after = json!({"a":1,"b":3,"c":5}).as_object().unwrap().clone();
        let changes = diff(&before, &after, &schema(&[]));
        assert_eq!(
            changes.iter().map(|c| c.path.as_str()).collect::<Vec<_>>(),
            ["b", "c", "d"]
        );
        assert_eq!(changes[1].before, None);
        assert_eq!(changes[2].after, None);
    }
    #[test]
    fn diff_skips_volatile_keys() {
        let before = json!({"stat_rx":1}).as_object().unwrap().clone();
        let after = json!({"stat_rx":2}).as_object().unwrap().clone();
        assert_eq!(diff(&before, &after, &schema(&["stat_*"])), Vec::new());
    }
    fn schema(volatile: &'static [&'static str]) -> crate::model::KindSchema {
        crate::model::KindSchema {
            read_only: &[],
            volatile,
            secret: &[],
            harmless: &[],
        }
    }
}
