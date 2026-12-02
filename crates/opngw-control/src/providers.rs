//! Common infrastructure provider contract (ROADMAP M15).
//!
//! Provider adapters own API-specific authentication and must never include credentials in
//! returned resource metadata or error messages.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

pub mod hetzner;
pub mod proxmox;

/// Safe values presented in the platform configuration form.
#[derive(Debug, Default, Serialize, ToSchema)]
pub struct ProviderCatalog {
    pub locations: Vec<CatalogOption>,
    pub server_types: Vec<CatalogOption>,
    pub images: Vec<CatalogOption>,
    pub networks: Vec<CatalogOption>,
    pub nodes: Vec<CatalogOption>,
    pub storages: Vec<CatalogOption>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CatalogOption {
    pub value: String,
    pub label: String,
}

/// Stable provider kind used by configuration and API adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    Proxmox,
    HetznerCloud,
    Docker,
}

/// Provider operation failure with a safe, user-facing message.
#[derive(Debug, thiserror::Error)]
#[error("infrastructure provider operation failed: {message}")]
pub struct ProviderError {
    message: String,
}

/// Stored provider configuration. Credentials are referenced from the write-only platform vault.
#[derive(Clone)]
pub struct ProviderRecord {
    pub id: Uuid,
    pub name: String,
    pub kind: ProviderKind,
    pub settings: serde_json::Value,
    pub credentials_secret_id: Option<Uuid>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl std::fmt::Debug for ProviderRecord {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProviderRecord")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("settings", &self.settings)
            .field("credentials_secret_id", &self.credentials_secret_id)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

impl ProviderError {
    /// Creates an error message after the adapter has removed secret values and response bodies.
    pub fn safe(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Requested virtual machine or local container host.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineSpec {
    pub name: String,
    pub location: String,
    pub size: String,
    pub image: String,
    pub network_id: Option<String>,
    pub firewall_id: Option<String>,
    pub placement_group_id: Option<String>,
}

/// Machine returned by a provider. Credential fields are deliberately absent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Machine {
    pub id: String,
    pub name: String,
    pub location: String,
    pub size: String,
    pub status: MachineStatus,
    pub public_ipv4: Option<String>,
    pub private_ipv4: Option<String>,
    pub labels: std::collections::BTreeMap<String, String>,
}

/// Normalized lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachineStatus {
    Provisioning,
    Running,
    Stopping,
    Stopped,
    Deleting,
    Error,
}

/// Private network request.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSpec {
    pub name: String,
    pub ipv4_cidr: String,
    pub location: String,
}

/// Desired public entry point for a pool of gateway servers.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoadBalancerSpec {
    pub name: String,
    pub location: String,
    pub load_balancer_type: String,
    pub listen_port: u16,
    pub destination_port: u16,
    pub health_check_port: u16,
    pub server_ids: Vec<String>,
}

/// Firewall rule in the normalized provider-neutral model.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRule {
    pub direction: FirewallDirection,
    pub protocol: FirewallProtocol,
    pub port_start: u16,
    pub port_end: u16,
    pub source_cidrs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallDirection {
    Ingress,
    Egress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallProtocol {
    Tcp,
    Udp,
    Icmp,
}

/// Provider-neutral asynchronous infrastructure operations.
#[async_trait::async_trait]
pub trait InfrastructureProvider: Send + Sync {
    /// Provider kind implemented by this adapter.
    fn kind(&self) -> ProviderKind;

    /// Creates a machine tagged with the supplied opngw resource ID.
    async fn create_machine(
        &self,
        resource_id: Uuid,
        spec: &MachineSpec,
    ) -> Result<Machine, ProviderError>;

    /// Lists machines carrying the opngw resource tag.
    async fn list_machines(&self) -> Result<Vec<Machine>, ProviderError>;

    /// Deletes a machine previously created by opngw.
    async fn delete_machine(
        &self,
        resource_id: Uuid,
        provider_id: &str,
    ) -> Result<(), ProviderError>;

    /// Creates or reconciles a private network.
    async fn ensure_network(
        &self,
        resource_id: Uuid,
        spec: &NetworkSpec,
    ) -> Result<String, ProviderError>;

    /// Deletes a network previously created by opngw.
    async fn delete_network(
        &self,
        resource_id: Uuid,
        provider_id: &str,
    ) -> Result<(), ProviderError>;

    /// Creates or reconciles a provider-managed load balancer and its gateway targets.
    async fn ensure_load_balancer(
        &self,
        resource_id: Uuid,
        spec: &LoadBalancerSpec,
    ) -> Result<String, ProviderError>;

    /// Deletes a load balancer previously created by opngw.
    async fn delete_load_balancer(
        &self,
        resource_id: Uuid,
        provider_id: &str,
    ) -> Result<(), ProviderError>;

    /// Creates or finds an opngw-owned placement group.
    async fn ensure_placement_group(
        &self,
        resource_id: Uuid,
        name: &str,
    ) -> Result<String, ProviderError>;

    /// Deletes a placement group previously created by opngw.
    async fn delete_placement_group(
        &self,
        resource_id: Uuid,
        provider_id: &str,
    ) -> Result<(), ProviderError>;

    /// Creates or reconciles firewall rules for an opngw-owned firewall.
    async fn apply_firewall(
        &self,
        resource_id: Uuid,
        provider_id: Option<&str>,
        rules: &[FirewallRule],
    ) -> Result<String, ProviderError>;

    /// Reserves a public floating IP and returns its provider ID and address.
    async fn reserve_floating_ip(
        &self,
        resource_id: Uuid,
        location: &str,
    ) -> Result<(String, String), ProviderError>;

    /// Releases a floating IP previously reserved by opngw.
    async fn release_floating_ip(
        &self,
        resource_id: Uuid,
        provider_id: &str,
    ) -> Result<(), ProviderError>;
}
