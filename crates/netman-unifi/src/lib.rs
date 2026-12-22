mod client;
mod kinds;

use async_trait::async_trait;
use client::{Client, failure, unsupported};
use netman_core::{
    adapter::{Adapter, ControllerInfo, GuardFinding, Planned},
    catalog::{Operation, Verb},
    config::ControllerConfig,
    error::{Delivery, Error, Result, VendorError},
    model::{Kind, KindSchema, Resource, Settings},
};
use reqwest::Method;
use secrecy::SecretString;

pub struct UnifiAdapter {
    client: Client,
}

impl UnifiAdapter {
    /// Configure a `UniFi` OS adapter without contacting the controller.
    ///
    /// # Errors
    /// Returns an error for invalid credentials or TLS configuration.
    pub fn connect(cfg: &ControllerConfig, key: SecretString) -> Result<Self> {
        Ok(Self {
            client: Client::connect(cfg, key)?,
        })
    }
}

#[async_trait]
impl Adapter for UnifiAdapter {
    fn vendor(&self) -> &'static str {
        "unifi"
    }
    fn supports(&self, op: &Operation) -> bool {
        matches!(op.verb, Verb::List | Verb::Show)
    }
    fn schema(&self, kind: Kind) -> &'static KindSchema {
        kinds::schema(kind)
    }
    fn settings_from_inputs(
        &self,
        _kind: Kind,
        _verb: Verb,
        _inputs: &Settings,
    ) -> Result<Settings> {
        Err(Error::Vendor(unsupported()))
    }
    async fn info(&self) -> std::result::Result<ControllerInfo, VendorError> {
        let info = self.client.info().await?;
        let version = info["applicationVersion"]
            .as_str()
            .ok_or_else(|| failure(Delivery::Unknown, "missing application version"))?
            .to_owned();
        Ok(ControllerInfo {
            version,
            site_id: self.client.site_id().await?.to_owned(),
        })
    }
    async fn list(&self, kind: Kind) -> std::result::Result<Vec<Resource>, VendorError> {
        let (path, official) = kinds::endpoint(kind);
        let data = if official {
            self.client.official_all(path).await?
        } else {
            self.client.legacy(Method::GET, path, None).await?
        };
        Ok(kinds::resources(kind, data))
    }
    async fn get(
        &self,
        kind: Kind,
        id: &str,
    ) -> std::result::Result<Option<Resource>, VendorError> {
        let resources = self.list(kind).await?;
        let mut r = if let Some(resource) = resources.iter().find(|r| r.id == id) {
            resource.clone()
        } else {
            // The engine also accepts exact names as show targets.
            let mut matches = resources.into_iter().filter(|r| r.name == id);
            let Some(resource) = matches.next() else {
                return Ok(None);
            };
            if matches.next().is_some() {
                return Ok(None);
            }
            resource
        };
        if let Some(path) = kinds::official_detail(&r) {
            let detail = self.client.official(Method::GET, &path, None).await?;
            r.official = Some(
                detail
                    .as_object()
                    .cloned()
                    .ok_or_else(|| failure(Delivery::Unknown, "invalid official resource"))?,
            );
        }
        Ok(Some(r))
    }
    async fn create(
        &self,
        _kind: Kind,
        _settings: &Settings,
    ) -> std::result::Result<String, VendorError> {
        Err(unsupported())
    }
    async fn update(
        &self,
        _current: &Resource,
        _patch: &Settings,
    ) -> std::result::Result<(), VendorError> {
        Err(unsupported())
    }
    async fn delete(&self, _current: &Resource) -> std::result::Result<(), VendorError> {
        Err(unsupported())
    }
    async fn guard(
        &self,
        _planned: &Planned<'_>,
    ) -> std::result::Result<GuardFinding, VendorError> {
        Ok(GuardFinding::PathUnknown("not supported yet".into()))
    }
}
