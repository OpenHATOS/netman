use crate::{
    adapter::Adapter,
    catalog::{OpClass, Operation, Verb},
    error::{Error, Result},
    model::{Kind, KindSchema, Resource, Settings, matches},
    redact,
    store::{Change, ChangeFilter, Origin, Scope, Store, parse_id},
};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

pub struct Engine {
    scope: Scope,
    adapter: Arc<dyn Adapter>,
    store: Arc<Store>,
    // Used by the change pipeline in Task 10.
    _change_lock: tokio::sync::Mutex<()>,
    change_wait: Duration,
}

pub struct Request {
    pub inputs: Settings,
    pub options: ChangeOptions,
    pub origin: Origin,
}

#[derive(Default)]
pub struct ChangeOptions {
    pub dry_run: bool,
    pub force: bool,
    pub overwrite: bool,
}

impl Engine {
    #[must_use]
    pub fn new(scope: Scope, adapter: Arc<dyn Adapter>, store: Arc<Store>) -> Self {
        Self {
            scope,
            adapter,
            store,
            _change_lock: tokio::sync::Mutex::new(()),
            change_wait: Duration::from_secs(30),
        }
    }

    #[must_use]
    pub fn with_change_wait(mut self, wait: Duration) -> Self {
        self.change_wait = wait;
        self
    }

    #[must_use]
    pub fn schema(&self, kind: Kind) -> &'static KindSchema {
        self.adapter.schema(kind)
    }

    /// Resolve a vendor ID or exact resource name.
    /// # Errors
    /// Returns an error on vendor failure, missing resource or ambiguous name.
    pub async fn resolve(&self, kind: Kind, target: &str) -> Result<Resource> {
        if let Some(resource) = self
            .adapter
            .get(kind, target)
            .await
            .map_err(Error::Vendor)?
        {
            return Ok(resource);
        }
        let mut candidates: Vec<_> = self
            .adapter
            .list(kind)
            .await
            .map_err(Error::Vendor)?
            .into_iter()
            .filter(|r| r.name == target)
            .collect();
        match candidates.len() {
            0 => Err(Error::NotFound(format!(
                "{} {target} not found",
                kind.as_str()
            ))),
            1 => Ok(candidates.remove(0)),
            _ => Err(Error::Ambiguous {
                name: target.into(),
                matches: candidates.into_iter().map(|r| (r.id, r.name)).collect(),
            }),
        }
    }

    fn unsupported(&self, op: &Operation) -> Error {
        Error::Unsupported {
            vendor: self.adapter.vendor().into(),
            operation: op.tool_name(),
        }
    }

    /// Execute a catalog operation.
    /// # Errors
    /// Returns an error if inputs are invalid, the operation is unsupported, or the read fails.
    pub async fn execute(&self, op: &Operation, req: Request) -> Result<Value> {
        validate(op, &req.inputs)?;
        if op.class == OpClass::Config || (op.kind.is_some() && !self.adapter.supports(op)) {
            return Err(self.unsupported(op));
        }
        match op.verb {
            Verb::List => {
                let kind = op.kind.ok_or_else(|| self.unsupported(op))?;
                let resources = self.adapter.list(kind).await.map_err(Error::Vendor)?;
                Ok(
                    json!({"items": resources.iter().map(|r| self.resource_output(r, false)).collect::<Vec<_>>() }),
                )
            }
            Verb::Show => {
                let kind = op.kind.ok_or_else(|| self.unsupported(op))?;
                let resource = self.resolve(kind, target(&req.inputs)?).await?;
                Ok(self.resource_output(&resource, true))
            }
            Verb::ConfigCheck => {
                let info = self.adapter.info().await.map_err(Error::Vendor)?;
                Ok(json!(info))
            }
            Verb::ChangeList => {
                let changes = self.store.changes(&ChangeFilter {
                    limit: 100,
                    kind: None,
                    outcome: None,
                })?;
                Ok(
                    json!({"items": changes.into_iter().filter(|c| c.new.scope == self.scope).map(|c| self.change_output(c)).collect::<Vec<_>>() }),
                )
            }
            Verb::ChangeShow => {
                let id = parse_id(target(&req.inputs)?)?;
                let change = self
                    .store
                    .change(id)?
                    .filter(|c| c.new.scope == self.scope)
                    .ok_or_else(|| Error::NotFound(format!("change {id} not found")))?;
                Ok(self.change_output(change))
            }
            _ => Err(self.unsupported(op)),
        }
    }

    fn resource_output(&self, resource: &Resource, show: bool) -> Value {
        let schema = self.schema(resource.kind);
        let mut result = json!({"id":resource.id,"name":resource.name,"settings": visible(&resource.settings, schema)});
        if show && let Some(official) = &resource.official {
            result["official"] = json!(visible(official, schema));
        }
        result
    }

    fn change_output(&self, mut change: Change) -> Value {
        let schema = self.schema(change.new.kind);
        if let Value::Object(inputs) = &change.new.inputs {
            change.new.inputs = json!(redact::settings(inputs, schema));
        }
        change.new.requested = redact::settings(&change.new.requested, schema);
        for resource in [&mut change.new.before, &mut change.finish.after]
            .into_iter()
            .flatten()
        {
            resource.settings = visible(&resource.settings, schema);
            resource.official = resource.official.as_ref().map(|s| visible(s, schema));
        }
        change.finish.side_effects = redact::changes(&change.finish.side_effects, schema);
        change.expected_before = change.expected_before.as_ref().map(|s| visible(s, schema));
        change.expected_after = change.expected_after.as_ref().map(|s| visible(s, schema));
        json!(change)
    }
}

fn visible(settings: &Settings, schema: &KindSchema) -> Settings {
    let mut settings = redact::settings(settings, schema);
    settings.retain(|key, _| !matches(schema.volatile, key));
    settings
}

fn target(inputs: &Settings) -> Result<&str> {
    inputs
        .get("target")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Usage("missing target".into()))
}

fn validate(op: &Operation, inputs: &Settings) -> Result<()> {
    let schema = op.input_schema();
    for (name, value) in inputs {
        let expected = schema["properties"]
            .get(name)
            .ok_or_else(|| Error::Usage(format!("unknown input {name}")))?;
        let valid = match expected["type"].as_str() {
            Some("string") => value.is_string(),
            Some("integer") => value.is_i64() || value.is_u64(),
            Some("boolean") => value.is_boolean(),
            Some("object") => value.is_object(),
            _ => false,
        };
        if !valid {
            return Err(Error::Usage(format!("invalid type for input {name}")));
        }
    }
    for input in op.inputs.iter().filter(|i| i.required) {
        if !inputs.contains_key(input.name) {
            return Err(Error::Usage(format!("missing input {}", input.name)));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        catalog::find,
        model::Resource,
        store::{DbKey, Interface},
        testing::FakeAdapter,
    };
    use serde_json::json;

    fn resource(id: &str, name: &str) -> Resource {
        Resource {
            kind: Kind::Networks,
            id: id.into(),
            name: name.into(),
            settings: Settings::new(),
            official: None,
        }
    }

    fn engine(resources: Vec<Resource>) -> (Engine, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &DbKey::from_bytes([9; 32])).unwrap();
        let scope = Scope {
            controller: "test".into(),
            site: "test".into(),
        };
        (
            Engine::new(
                scope,
                Arc::new(FakeAdapter::new(resources)),
                Arc::new(store),
            ),
            dir,
        )
    }

    fn request(inputs: Value) -> Request {
        let Value::Object(inputs) = inputs else {
            panic!("expected object inputs");
        };
        Request {
            inputs,
            options: ChangeOptions::default(),
            origin: Origin {
                interface: Interface::Cli,
                os_user: "tester".into(),
                pid: 1,
                client: None,
                actor: None,
                reason: None,
            },
        }
    }

    #[tokio::test]
    async fn resolve_accepts_id_or_exact_name() {
        let (engine, _dir) = engine(vec![resource("a", "Alpha")]);
        for target in ["a", "Alpha"] {
            assert_eq!(
                engine.resolve(Kind::Networks, target).await.unwrap().id,
                "a"
            );
        }
        assert!(matches!(
            engine.resolve(Kind::Networks, "alpha").await,
            Err(Error::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn an_id_match_wins_over_a_name_match() {
        let (engine, _dir) = engine(vec![resource("x", "Alpha"), resource("b", "x")]);
        assert_eq!(engine.resolve(Kind::Networks, "x").await.unwrap().id, "x");
    }

    #[tokio::test]
    async fn duplicate_names_are_ambiguous() {
        let (engine, _dir) = engine(vec![resource("a", "Alpha"), resource("b", "Alpha")]);
        let Err(Error::Ambiguous { name, matches }) = engine.resolve(Kind::Networks, "Alpha").await
        else {
            panic!("expected ambiguity");
        };
        assert_eq!(name, "Alpha");
        assert_eq!(matches.len(), 2);
        assert!(matches.contains(&("a".into(), "Alpha".into())));
        assert!(matches.contains(&("b".into(), "Alpha".into())));
    }

    #[tokio::test]
    async fn output_hides_secrets_and_live_status() {
        let mut r = resource("a", "Alpha");
        r.settings = json!({"secret":"invented-secret", "stat_rx":42, "nested":[{"secret":"nested-secret"}]}).as_object().unwrap().clone();
        r.official = Some(json!({"secret":"official-secret", "nested":[{"secret":"official-nested-secret"}], "stat_rx":42}).as_object().unwrap().clone());
        let (engine, _dir) = engine(vec![r]);
        let output = engine
            .execute(
                find("networks_show").unwrap(),
                request(json!({"target":"a"})),
            )
            .await
            .unwrap();
        assert_eq!(output["settings"]["secret"], "[redacted]");
        assert_eq!(output["settings"]["nested"][0]["secret"], "[redacted]");
        assert_eq!(output["official"]["secret"], "[redacted]");
        assert_eq!(output["official"]["nested"][0]["secret"], "[redacted]");
        for secret in [
            "invented-secret",
            "nested-secret",
            "official-secret",
            "official-nested-secret",
        ] {
            assert!(!output.to_string().contains(secret));
        }
        assert!(output["settings"].get("stat_rx").is_none());
        assert!(output["official"].get("stat_rx").is_none());
    }

    #[tokio::test]
    async fn unsupported_operation_names_the_vendor() {
        let (engine, _dir) = engine(vec![]);
        let error = engine
            .execute(
                find("networks_create").unwrap(),
                request(json!({"name":"test"})),
            )
            .await
            .unwrap_err();
        assert!(matches!(&error, Error::Unsupported { vendor, .. } if vendor == "fake"));
    }

    #[tokio::test]
    async fn unknown_input_is_a_usage_error() {
        let (engine, _dir) = engine(vec![]);
        let error = engine
            .execute(find("networks_list").unwrap(), request(json!({"vlna":3})))
            .await
            .unwrap_err();
        assert!(matches!(&error, Error::Usage(message) if message.contains("vlna")));
    }
}
