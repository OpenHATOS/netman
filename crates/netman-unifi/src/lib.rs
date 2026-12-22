mod client;
mod guard;
mod kinds;
mod networks;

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
use std::{net::IpAddr, time::Duration};

pub struct UnifiAdapter {
    client: Client,
    controller: reqwest::Url,
    local_ip: Option<IpAddr>,
}

impl UnifiAdapter {
    /// Configure a `UniFi` OS adapter without contacting the controller.
    ///
    /// # Errors
    /// Returns an error for invalid credentials or TLS configuration.
    pub fn connect(cfg: &ControllerConfig, key: SecretString) -> Result<Self> {
        Self::connect_with_timeout(cfg, key, Duration::from_secs(30))
    }

    /// Configure an adapter with a custom request timeout.
    ///
    /// # Errors
    /// Returns an error for invalid credentials or TLS configuration.
    pub fn connect_with_timeout(
        cfg: &ControllerConfig,
        key: SecretString,
        timeout: Duration,
    ) -> Result<Self> {
        Ok(Self {
            client: Client::connect(cfg, key, timeout)?,
            controller: cfg.url.clone(),
            local_ip: None,
        })
    }
    /// Override the local address used to identify this computer.
    #[must_use]
    pub fn with_local_ip(mut self, ip: IpAddr) -> Self {
        self.local_ip = Some(ip);
        self
    }
}

#[async_trait]
impl Adapter for UnifiAdapter {
    fn vendor(&self) -> &'static str {
        "unifi"
    }
    fn supports(&self, op: &Operation) -> bool {
        matches!(op.verb, Verb::List | Verb::Show)
            || (op.kind == Some(Kind::Networks)
                && matches!(op.verb, Verb::Create | Verb::Update | Verb::Delete))
    }
    fn schema(&self, kind: Kind) -> &'static KindSchema {
        kinds::schema(kind)
    }
    fn settings_from_inputs(&self, kind: Kind, verb: Verb, inputs: &Settings) -> Result<Settings> {
        if kind == Kind::Networks {
            networks::settings_from_inputs(verb, inputs)
        } else {
            Err(Error::Vendor(unsupported()))
        }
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
        kinds::resources(kind, data)
    }
    async fn get(
        &self,
        kind: Kind,
        id: &str,
    ) -> std::result::Result<Option<Resource>, VendorError> {
        let Some(mut r) = self.list(kind).await?.into_iter().find(|r| r.id == id) else {
            return Ok(None);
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
    fn has_create_id(&self, resource: &Resource) -> bool {
        resource.kind != Kind::Networks
            || resource
                .settings
                .get("external_id")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|id| !id.trim().is_empty())
    }
    async fn create(
        &self,
        kind: Kind,
        settings: &Settings,
    ) -> std::result::Result<String, VendorError> {
        if kind == Kind::Networks {
            networks::create(&self.client, settings).await
        } else {
            Err(unsupported())
        }
    }
    async fn update(
        &self,
        current: &Resource,
        patch: &Settings,
    ) -> std::result::Result<(), VendorError> {
        if current.kind == Kind::Networks {
            networks::update(&self.client, current, patch).await
        } else {
            Err(unsupported())
        }
    }
    async fn delete(&self, current: &Resource) -> std::result::Result<(), VendorError> {
        if current.kind == Kind::Networks {
            networks::delete(&self.client, current).await
        } else {
            Err(unsupported())
        }
    }
    async fn guard(&self, planned: &Planned<'_>) -> std::result::Result<GuardFinding, VendorError> {
        if planned.kind != Kind::Networks {
            return Ok(GuardFinding::PathUnknown("not supported yet".into()));
        }
        if planned.action != netman_core::store::Action::Create
            && let Some(current) = planned.current
            && let Err(error) = networks::check_protection(current, planned.action)
        {
            return Ok(GuardFinding::Protected(error.message));
        }
        Ok(guard::check(&self.client, &self.controller, self.local_ip, planned).await)
    }
}
