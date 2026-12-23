use crate::{
    catalog::{Operation, Verb},
    error::{self, VendorError},
    model::{Kind, KindSchema, Resource, Settings},
    store::Action,
};
use async_trait::async_trait;
use serde::Serialize;

#[async_trait]
pub trait Adapter: Send + Sync {
    fn vendor(&self) -> &'static str;
    fn supports(&self, op: &Operation) -> bool;
    fn schema(&self, kind: Kind) -> &'static KindSchema;
    /// Translate operation inputs into vendor settings.
    /// # Errors
    /// Returns an error for invalid inputs.
    fn settings_from_inputs(
        &self,
        kind: Kind,
        verb: Verb,
        inputs: &Settings,
    ) -> error::Result<Settings>;
    /// Validate requested settings against the current resource before preview or write.
    /// # Errors
    /// Returns an error if the combined settings violate a rule touched by the patch.
    fn validate_update(&self, _current: &Resource, _patch: &Settings) -> error::Result<()> {
        Ok(())
    }
    async fn info(&self) -> Result<ControllerInfo, VendorError>;
    async fn list(&self, kind: Kind) -> Result<Vec<Resource>, VendorError>;
    async fn get(&self, kind: Kind, id: &str) -> Result<Option<Resource>, VendorError>;
    /// Read only the separate official detail for an already-read resource.
    async fn get_official_detail(
        &self,
        _resource: &Resource,
    ) -> Result<Option<Settings>, VendorError> {
        Ok(None)
    }
    /// Whether this resource is expected to have a separate official detail record.
    fn expects_official_detail(&self, _resource: &Resource) -> bool {
        false
    }
    /// Read the primary resource without optional detail enrichment for write verification.
    async fn get_for_write(&self, kind: Kind, id: &str) -> Result<Option<Resource>, VendorError> {
        self.get(kind, id).await
    }
    /// Whether a listed resource has the ID needed to confirm its creation.
    fn has_create_id(&self, _resource: &Resource) -> bool {
        true
    }
    async fn create(&self, kind: Kind, settings: &Settings) -> Result<String, VendorError>;
    async fn update(&self, current: &Resource, patch: &Settings) -> Result<(), VendorError>;
    async fn delete(&self, current: &Resource) -> Result<(), VendorError>;
    async fn guard(&self, planned: &Planned<'_>) -> Result<GuardFinding, VendorError>;
}

#[derive(Debug, Serialize)]
pub struct ControllerInfo {
    pub version: String,
    pub site_id: String,
}

pub struct Planned<'a> {
    pub action: Action,
    pub kind: Kind,
    pub current: Option<&'a Resource>,
    pub patch: &'a Settings,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardFinding {
    Safe,
    Risky(Vec<String>),
    Protected(String),
    PathUnknown(String),
}
