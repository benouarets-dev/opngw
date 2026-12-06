//! Hetzner Cloud server lifecycle adapter.
//!
//! API details follow the official Cloud API reference: <https://docs.hetzner.cloud/reference/cloud>.

use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, StatusCode, header};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    FirewallRule, InfrastructureProvider, Machine, MachineSpec, MachineStatus, NetworkSpec,
    ProviderError, ProviderKind,
};
use crate::providers::ProviderRecord;

const API: &str = "https://api.hetzner.cloud/v1";
const TIMEOUT: Duration = Duration::from_secs(20);
const MAX_RESPONSE: usize = 2 * 1024 * 1024;
const RESOURCE_LABEL: &str = "opngw.com/resource-id";
/// Label of resources created before the project moved to opngw.com; still recognized.
const LEGACY_RESOURCE_LABEL: &str = "opngw.io/resource-id";

/// The opngw resource id a Hetzner object is labelled with (current or legacy label).
fn resource_label(item: &Value) -> Option<&str> {
    item["labels"][RESOURCE_LABEL]
        .as_str()
        .or_else(|| item["labels"][LEGACY_RESOURCE_LABEL].as_str())
}

type Http = HyperClient<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// Hetzner Cloud client bound to one API token.
pub struct HetznerCloudProvider {
    http: Http,
    token: String,
}

impl std::fmt::Debug for HetznerCloudProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("HetznerCloudProvider { token: [redacted] }")
    }
}

impl HetznerCloudProvider {
    /// Reads a bounded catalog for the platform provider form.
    ///
    /// # Errors
    ///
    /// Returns a redacted provider error if a request fails or the answer is invalid.
    pub async fn catalog(&self) -> Result<super::ProviderCatalog, ProviderError> {
        let mut catalog = super::ProviderCatalog::default();
        for (path, root, target) in [
            ("/locations", "locations", &mut catalog.locations),
            ("/server_types", "server_types", &mut catalog.server_types),
            ("/images?type=system", "images", &mut catalog.images),
            ("/networks", "networks", &mut catalog.networks),
        ] {
            for page in 1..=20 {
                let separator = if path.contains('?') { '&' } else { '?' };
                let (_, response) = self
                    .call(
                        Method::GET,
                        &format!("{path}{separator}per_page=50&page={page}"),
                        None,
                    )
                    .await?;
                let items = response[root]
                    .as_array()
                    .ok_or_else(|| ProviderError::safe("Hetzner returned an invalid catalog"))?;
                for item in items {
                    let value = if root == "networks" {
                        item["id"].as_u64().map(|id| id.to_string())
                    } else {
                        item["name"].as_str().map(str::to_owned)
                    };
                    if let Some(value) = value {
                        let description = item["description"].as_str().unwrap_or_default();
                        let label = if root == "networks" {
                            format!("{} ({value})", item["name"].as_str().unwrap_or("Network"))
                        } else if description.is_empty() {
                            value.clone()
                        } else {
                            format!("{value} · {description}")
                        };
                        target.push(super::CatalogOption { value, label });
                    }
                }
                if items.len() < 50 {
                    break;
                }
                if page == 20 {
                    return Err(ProviderError::safe("Hetzner catalog is too large"));
                }
            }
        }
        Ok(catalog)
    }

    /// Opens a Hetzner provider record using the configured Vault.
    ///
    /// Credential JSON must be `{"api_token":"..."}`. The token is never logged or
    /// included in an adapter error.
    ///
    /// # Errors
    ///
    /// Returns a redacted provider error if the record or its secret is unusable.
    pub fn from_record(
        record: &ProviderRecord,
        secret: &crate::secrets::PlatformSecret,
        vault: &opngw_pki::vault::Vault,
    ) -> Result<Self, ProviderError> {
        if record.kind != ProviderKind::HetznerCloud {
            return Err(ProviderError::safe("provider record is not Hetzner Cloud"));
        }
        if record.credentials_secret_id != Some(secret.id) {
            return Err(ProviderError::safe(
                "Hetzner credential secret does not match the provider reference",
            ));
        }
        let credentials = crate::secrets::open(vault, secret)
            .map_err(|_| ProviderError::safe("cannot open Hetzner API secret"))?;
        let value: Value = serde_json::from_slice(&credentials)
            .map_err(|_| ProviderError::safe("Hetzner credentials have an invalid format"))?;
        let token = value
            .get("api_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .ok_or_else(|| ProviderError::safe("Hetzner API token is missing"))?
            .to_owned();
        let connector = HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_only()
            .enable_http1()
            .build();
        Ok(Self {
            http: HyperClient::builder(TokioExecutor::new()).build(connector),
            token,
        })
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(StatusCode, Value), ProviderError> {
        let url = format!("{API}{path}");
        let mut builder = Request::builder()
            .method(method)
            .uri(&url)
            .header(header::ACCEPT, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token));
        let request_body = match body {
            Some(value) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Full::from(Bytes::from(value.to_string()))
            }
            None => Full::default(),
        };
        let request = builder
            .body(request_body)
            .map_err(|_| ProviderError::safe("cannot build Hetzner API request"))?;
        let response = tokio::time::timeout(TIMEOUT, self.http.request(request))
            .await
            .map_err(|_| ProviderError::safe("Hetzner API request timed out"))?
            .map_err(|_| ProviderError::safe("cannot connect to Hetzner Cloud API"))?;
        let status = response.status();
        let bytes = Limited::new(response.into_body(), MAX_RESPONSE)
            .collect()
            .await
            .map_err(|_| ProviderError::safe("Hetzner API response was invalid or too large"))?
            .to_bytes();
        let value: Value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .map_err(|_| ProviderError::safe("Hetzner API returned invalid JSON"))?
        };
        if !status.is_success() {
            let code = value
                .get("error")
                .and_then(|error| error.get("code"))
                .and_then(Value::as_str)
                .unwrap_or("provider_error");
            return Err(ProviderError::safe(format!(
                "Hetzner API returned HTTP {status} ({code})"
            )));
        }
        Ok((status, value))
    }

    async fn wait_action(&self, id: u64) -> Result<(), ProviderError> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
        loop {
            let (_, value) = self
                .call(Method::GET, &format!("/actions/{id}"), None)
                .await?;
            match value["action"]["status"].as_str() {
                Some("success") => return Ok(()),
                Some("error") => {
                    return Err(ProviderError::safe("Hetzner server action failed"));
                }
                Some("running") => {}
                _ => {
                    return Err(ProviderError::safe(
                        "Hetzner returned an invalid action status",
                    ));
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(ProviderError::safe(
                    "timed out waiting for Hetzner server action",
                ));
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    async fn find_network(&self, resource_id: Uuid) -> Result<Option<Value>, ProviderError> {
        for page in 1..=100 {
            let (_, response) = self
                .call(
                    Method::GET,
                    &format!("/networks?per_page=50&page={page}"),
                    None,
                )
                .await?;
            let networks = response["networks"]
                .as_array()
                .ok_or_else(|| ProviderError::safe("Hetzner network list is invalid"))?;
            if let Some(network) = networks
                .iter()
                .find(|network| resource_label(network) == Some(&resource_id.to_string()))
            {
                return Ok(Some(network.clone()));
            }
            if networks.len() < 50 {
                return Ok(None);
            }
        }
        Err(ProviderError::safe(
            "Hetzner network list exceeded the safe pagination limit",
        ))
    }

    async fn find_floating_ip(&self, resource_id: Uuid) -> Result<Option<Value>, ProviderError> {
        for page in 1..=100 {
            let (_, response) = self
                .call(
                    Method::GET,
                    &format!("/floating_ips?per_page=50&page={page}"),
                    None,
                )
                .await?;
            let items = response["floating_ips"]
                .as_array()
                .ok_or_else(|| ProviderError::safe("Hetzner floating IP list is invalid"))?;
            if let Some(item) = items
                .iter()
                .find(|item| resource_label(item) == Some(&resource_id.to_string()))
            {
                return Ok(Some(item.clone()));
            }
            if items.len() < 50 {
                return Ok(None);
            }
        }
        Err(ProviderError::safe(
            "Hetzner floating IP list exceeded the safe pagination limit",
        ))
    }

    async fn find_load_balancer(&self, resource_id: Uuid) -> Result<Option<Value>, ProviderError> {
        for page in 1..=100 {
            let (_, response) = self
                .call(
                    Method::GET,
                    &format!("/load_balancers?per_page=50&page={page}"),
                    None,
                )
                .await?;
            let items = response["load_balancers"]
                .as_array()
                .ok_or_else(|| ProviderError::safe("Hetzner load balancer list is invalid"))?;
            if let Some(item) = items
                .iter()
                .find(|item| resource_label(item) == Some(&resource_id.to_string()))
            {
                return Ok(Some(item.clone()));
            }
            if items.len() < 50 {
                return Ok(None);
            }
        }
        Err(ProviderError::safe(
            "Hetzner load balancer list exceeded the safe pagination limit",
        ))
    }

    async fn find_placement_group(
        &self,
        resource_id: Uuid,
    ) -> Result<Option<Value>, ProviderError> {
        for page in 1..=100 {
            let (_, response) = self
                .call(
                    Method::GET,
                    &format!("/placement_groups?per_page=50&page={page}"),
                    None,
                )
                .await?;
            let items = response["placement_groups"]
                .as_array()
                .ok_or_else(|| ProviderError::safe("Hetzner placement group list is invalid"))?;
            if let Some(item) = items
                .iter()
                .find(|item| resource_label(item) == Some(&resource_id.to_string()))
            {
                return Ok(Some(item.clone()));
            }
            if items.len() < 50 {
                return Ok(None);
            }
        }
        Err(ProviderError::safe(
            "Hetzner placement group list exceeded the safe pagination limit",
        ))
    }

    fn load_balancer_request(
        spec: &super::LoadBalancerSpec,
    ) -> Result<(Vec<u64>, Value), ProviderError> {
        let valid_name = |value: &str| {
            !value.is_empty()
                && value.len() <= 63
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
                && value.as_bytes()[0].is_ascii_alphanumeric()
                && value.as_bytes()[value.len() - 1].is_ascii_alphanumeric()
        };
        if !valid_name(&spec.name) {
            return Err(ProviderError::safe(
                "load balancer name must use lowercase letters, digits and hyphens",
            ));
        }
        if !valid_name(&spec.location) {
            return Err(ProviderError::safe("invalid Hetzner location name"));
        }
        if spec.load_balancer_type.is_empty()
            || !spec
                .load_balancer_type
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(ProviderError::safe("invalid Hetzner load balancer type"));
        }
        if spec.listen_port == 0 || spec.destination_port == 0 || spec.health_check_port == 0 {
            return Err(ProviderError::safe(
                "load balancer ports must be between 1 and 65535",
            ));
        }
        let mut server_ids = std::collections::BTreeSet::new();
        for server_id in &spec.server_ids {
            let id = server_id
                .parse::<u64>()
                .map_err(|_| ProviderError::safe("Hetzner server ID must be numeric"))?;
            server_ids.insert(id);
        }
        if server_ids.is_empty() {
            return Err(ProviderError::safe(
                "a Hetzner load balancer requires at least one gateway server",
            ));
        }
        let service = json!({
            "protocol": "tcp",
            "listen_port": spec.listen_port,
            "destination_port": spec.destination_port,
            "proxyprotocol": true,
            "health_check": {
                "protocol": "tcp",
                "port": spec.health_check_port,
                "interval": 15,
                "timeout": 10,
                "retries": 3,
            },
        });
        Ok((server_ids.into_iter().collect(), service))
    }

    async fn wait_actions(&self, actions: &[Value]) -> Result<(), ProviderError> {
        for action in actions {
            if let Some(id) = action["id"].as_u64() {
                self.wait_action(id).await?;
            }
        }
        Ok(())
    }

    async fn run_action(&self, path: &str, body: &Value) -> Result<(), ProviderError> {
        let (_, response) = self.call(Method::POST, path, Some(body)).await?;
        if let Some(id) = response["action"]["id"].as_u64() {
            self.wait_action(id).await?;
        }
        if let Some(actions) = response["actions"].as_array() {
            self.wait_actions(actions).await?;
        }
        Ok(())
    }

    async fn reconcile_load_balancer(
        &self,
        id: u64,
        resource_id: Uuid,
        spec: &super::LoadBalancerSpec,
        server_ids: &[u64],
        service: &Value,
    ) -> Result<(), ProviderError> {
        let (_, response) = self
            .call(Method::GET, &format!("/load_balancers/{id}"), None)
            .await?;
        let load_balancer = &response["load_balancer"];
        Self::assert_owned(load_balancer, resource_id)?;
        if load_balancer["location"]["name"].as_str() != Some(&spec.location)
            || load_balancer["load_balancer_type"]["name"].as_str()
                != Some(&spec.load_balancer_type)
        {
            return Err(ProviderError::safe(
                "existing Hetzner load balancer location and type cannot be changed",
            ));
        }
        if load_balancer["name"].as_str() != Some(&spec.name) {
            self.call(
                Method::PUT,
                &format!("/load_balancers/{id}"),
                Some(&json!({ "name": spec.name })),
            )
            .await?;
        }

        let services = load_balancer["services"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let has_service = services
            .iter()
            .any(|item| item["listen_port"].as_u64() == Some(u64::from(spec.listen_port)));
        let service_path = if has_service {
            format!("/load_balancers/{id}/actions/update_service")
        } else {
            format!("/load_balancers/{id}/actions/add_service")
        };
        self.run_action(&service_path, service).await?;
        for current in services {
            if let Some(port) = current["listen_port"].as_u64()
                && port != u64::from(spec.listen_port)
            {
                self.run_action(
                    &format!("/load_balancers/{id}/actions/delete_service"),
                    &json!({ "listen_port": port }),
                )
                .await?;
            }
        }

        let desired: std::collections::BTreeSet<u64> = server_ids.iter().copied().collect();
        let current: std::collections::BTreeSet<u64> = load_balancer["targets"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|target| target["type"].as_str() == Some("server"))
            .filter_map(|target| target["server"]["id"].as_u64())
            .collect();
        // Add new gateways before removing old targets so a reconfiguration does not
        // unnecessarily leave the load balancer without a healthy target.
        for server_id in desired.difference(&current) {
            self.run_action(
                &format!("/load_balancers/{id}/actions/add_target"),
                &json!({ "type": "server", "server": { "id": server_id } }),
            )
            .await?;
        }
        for server_id in current.difference(&desired) {
            self.run_action(
                &format!("/load_balancers/{id}/actions/remove_target"),
                &json!({ "type": "server", "server": { "id": server_id } }),
            )
            .await?;
        }
        Ok(())
    }

    fn firewall_rules(rules: &[FirewallRule]) -> Result<Vec<Value>, ProviderError> {
        rules
            .iter()
            .map(|rule| {
                if rule.direction == super::FirewallDirection::Ingress
                    && rule.source_cidrs.is_empty()
                {
                    return Err(ProviderError::safe(
                        "Hetzner ingress firewall rules require source CIDRs",
                    ));
                }
                if rule.direction == super::FirewallDirection::Egress
                    && rule.source_cidrs.is_empty()
                {
                    return Err(ProviderError::safe(
                        "Hetzner egress firewall rules require destination CIDRs",
                    ));
                }
                if rule.protocol != super::FirewallProtocol::Icmp
                    && (rule.port_start == 0 || rule.port_end < rule.port_start)
                {
                    return Err(ProviderError::safe("invalid firewall port range"));
                }
                let mut value = json!({
                    "direction": match rule.direction {
                        super::FirewallDirection::Ingress => "in",
                        super::FirewallDirection::Egress => "out",
                    },
                    "protocol": match rule.protocol {
                        super::FirewallProtocol::Tcp => "tcp",
                        super::FirewallProtocol::Udp => "udp",
                        super::FirewallProtocol::Icmp => "icmp",
                    },
                });
                if rule.protocol != super::FirewallProtocol::Icmp {
                    value["port"] = json!(if rule.port_start == rule.port_end {
                        rule.port_start.to_string()
                    } else {
                        format!("{}-{}", rule.port_start, rule.port_end)
                    });
                }
                value[match rule.direction {
                    super::FirewallDirection::Ingress => "source_ips",
                    super::FirewallDirection::Egress => "destination_ips",
                }] = json!(rule.source_cidrs);
                Ok(value)
            })
            .collect()
    }

    async fn network_zone(&self, location: &str) -> Result<String, ProviderError> {
        if location.is_empty()
            || !location
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(ProviderError::safe("invalid Hetzner location name"));
        }
        let (_, response) = self
            .call(Method::GET, &format!("/locations/{location}"), None)
            .await?;
        response["location"]["network_zone"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| ProviderError::safe("Hetzner location has no network zone"))
    }

    fn machine(value: &Value) -> Result<Machine, ProviderError> {
        let id = value["id"]
            .as_u64()
            .ok_or_else(|| ProviderError::safe("Hetzner server response has no ID"))?;
        let status = match value["status"].as_str().unwrap_or_default() {
            "initializing" | "starting" | "rebuilding" | "migrating" => MachineStatus::Provisioning,
            "running" => MachineStatus::Running,
            "stopping" => MachineStatus::Stopping,
            "off" => MachineStatus::Stopped,
            "deleting" => MachineStatus::Deleting,
            _ => MachineStatus::Error,
        };
        let labels = value["labels"].as_object().map_or_default(|labels| {
            labels
                .iter()
                .filter_map(|(key, value)| {
                    value.as_str().map(|value| (key.clone(), value.to_owned()))
                })
                .collect()
        });
        Ok(Machine {
            id: id.to_string(),
            name: value["name"].as_str().unwrap_or_default().to_owned(),
            location: value["datacenter"]["location"]["name"]
                .as_str()
                .or_else(|| value["location"]["name"].as_str())
                .unwrap_or_default()
                .to_owned(),
            size: value["server_type"]["name"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            status,
            public_ipv4: value["public_net"]["ipv4"]["ip"]
                .as_str()
                .map(str::to_owned),
            private_ipv4: value["private_net"][0]["ip"].as_str().map(str::to_owned),
            labels,
        })
    }

    fn assert_owned(value: &Value, resource_id: Uuid) -> Result<(), ProviderError> {
        if resource_label(value) == Some(&resource_id.to_string()) {
            Ok(())
        } else {
            Err(ProviderError::safe(
                "Hetzner resource is not owned by this opngw resource ID",
            ))
        }
    }
}

#[async_trait::async_trait]
impl InfrastructureProvider for HetznerCloudProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::HetznerCloud
    }

    async fn create_machine(
        &self,
        resource_id: Uuid,
        spec: &MachineSpec,
    ) -> Result<Machine, ProviderError> {
        let placement_group_id = if let Some(provider_id) = &spec.placement_group_id {
            let id = provider_id
                .parse::<u64>()
                .map_err(|_| ProviderError::safe("Hetzner placement group ID must be numeric"))?;
            let (_, response) = self
                .call(Method::GET, &format!("/placement_groups/{id}"), None)
                .await?;
            Self::assert_owned(&response["placement_group"], resource_id)?;
            Some(id)
        } else {
            None
        };
        let mut payload = json!({
            "name": spec.name,
            "server_type": spec.size,
            "image": spec.image,
            "location": spec.location,
            "start_after_create": true,
            "public_net": { "enable_ipv4": true, "enable_ipv6": true },
            "labels": { RESOURCE_LABEL: resource_id.to_string() },
        });
        if let Some(user_data) = &spec.user_data {
            // Hetzner accepts at most 32 KiB of cloud-init user data.
            if user_data.len() > 32 * 1024 {
                return Err(ProviderError::safe("cloud-init user data exceeds 32 KiB"));
            }
            payload["user_data"] = json!(user_data);
        }
        if let Some(network_id) = &spec.network_id {
            let network_id = network_id
                .parse::<u64>()
                .map_err(|_| ProviderError::safe("Hetzner network ID must be numeric"))?;
            payload["networks"] = json!([network_id]);
        }
        if let Some(firewall_id) = &spec.firewall_id {
            let firewall_id = firewall_id
                .parse::<u64>()
                .map_err(|_| ProviderError::safe("Hetzner firewall ID must be numeric"))?;
            payload["firewalls"] = json!([{ "firewall": firewall_id }]);
        }
        let (_, response) = self.call(Method::POST, "/servers", Some(&payload)).await?;
        if let Some(action) = response["action"]["id"].as_u64() {
            self.wait_action(action).await?;
        }
        if let Some(placement_group_id) = placement_group_id {
            let server_id = response["server"]["id"]
                .as_u64()
                .ok_or_else(|| ProviderError::safe("Hetzner server response has no ID"))?;
            self.run_action(
                &format!("/servers/{server_id}/actions/add_to_placement_group"),
                &json!({ "placement_group": placement_group_id }),
            )
            .await?;
        }
        Self::machine(&response["server"])
    }

    async fn list_machines(&self) -> Result<Vec<Machine>, ProviderError> {
        let mut machines = Vec::new();
        for page in 1..=100 {
            let (_, response) = self
                .call(
                    Method::GET,
                    &format!("/servers?per_page=50&page={page}"),
                    None,
                )
                .await?;
            let servers = response["servers"]
                .as_array()
                .ok_or_else(|| ProviderError::safe("Hetzner server list is invalid"))?;
            for server in servers {
                if resource_label(server).is_some() {
                    machines.push(Self::machine(server)?);
                }
            }
            if servers.len() < 50 {
                return Ok(machines);
            }
        }
        Err(ProviderError::safe(
            "Hetzner server list exceeded the safe pagination limit",
        ))
    }

    async fn delete_machine(
        &self,
        resource_id: Uuid,
        provider_id: &str,
    ) -> Result<(), ProviderError> {
        let id = provider_id
            .parse::<u64>()
            .map_err(|_| ProviderError::safe("Hetzner server ID must be numeric"))?;
        let (_, response) = self
            .call(Method::GET, &format!("/servers/{id}"), None)
            .await?;
        Self::assert_owned(&response["server"], resource_id)?;
        self.call(Method::DELETE, &format!("/servers/{id}"), None)
            .await?;
        Ok(())
    }

    async fn ensure_network(
        &self,
        resource_id: Uuid,
        spec: &NetworkSpec,
    ) -> Result<String, ProviderError> {
        let zone = self.network_zone(&spec.location).await?;
        let (id, has_subnet) = if let Some(network) = self.find_network(resource_id).await? {
            if network["ip_range"].as_str() != Some(&spec.ipv4_cidr) {
                return Err(ProviderError::safe(
                    "existing Hetzner network CIDR differs from the requested CIDR",
                ));
            }
            let id = network["id"]
                .as_u64()
                .ok_or_else(|| ProviderError::safe("Hetzner network response has no ID"))?;
            let has_subnet = network["subnets"].as_array().is_some_and(|subnets| {
                subnets.iter().any(|subnet| {
                    subnet["type"].as_str() == Some("cloud")
                        && subnet["network_zone"].as_str() == Some(&zone)
                        && subnet["ip_range"].as_str() == Some(&spec.ipv4_cidr)
                })
            });
            (id, has_subnet)
        } else {
            let payload = json!({
                "name": spec.name,
                "ip_range": spec.ipv4_cidr,
                "labels": { RESOURCE_LABEL: resource_id.to_string() },
            });
            let (_, response) = self.call(Method::POST, "/networks", Some(&payload)).await?;
            let id = response["network"]["id"]
                .as_u64()
                .ok_or_else(|| ProviderError::safe("Hetzner network response has no ID"))?;
            if let Some(action_id) = response["action"]["id"].as_u64() {
                self.wait_action(action_id).await?;
            }
            (id, false)
        };
        if !has_subnet {
            let subnet = json!({
                "type": "cloud",
                "network_zone": zone,
                "ip_range": spec.ipv4_cidr,
            });
            let (_, response) = self
                .call(
                    Method::POST,
                    &format!("/networks/{id}/actions/add_subnet"),
                    Some(&subnet),
                )
                .await?;
            if let Some(action_id) = response["action"]["id"].as_u64() {
                self.wait_action(action_id).await?;
            }
        }
        Ok(id.to_string())
    }

    async fn delete_network(
        &self,
        resource_id: Uuid,
        provider_id: &str,
    ) -> Result<(), ProviderError> {
        let id = provider_id
            .parse::<u64>()
            .map_err(|_| ProviderError::safe("Hetzner network ID must be numeric"))?;
        let (_, response) = self
            .call(Method::GET, &format!("/networks/{id}"), None)
            .await?;
        Self::assert_owned(&response["network"], resource_id)?;
        self.call(Method::DELETE, &format!("/networks/{id}"), None)
            .await?;
        Ok(())
    }

    async fn ensure_load_balancer(
        &self,
        resource_id: Uuid,
        spec: &super::LoadBalancerSpec,
    ) -> Result<String, ProviderError> {
        let (server_ids, service) = Self::load_balancer_request(spec)?;
        if let Some(load_balancer) = self.find_load_balancer(resource_id).await? {
            let id = load_balancer["id"]
                .as_u64()
                .ok_or_else(|| ProviderError::safe("Hetzner load balancer has no ID"))?;
            self.reconcile_load_balancer(id, resource_id, spec, &server_ids, &service)
                .await?;
            return Ok(id.to_string());
        }

        let targets: Vec<Value> = server_ids
            .iter()
            .map(|id| json!({ "type": "server", "server": { "id": id } }))
            .collect();
        let name = spec.name.clone();
        let (_, response) = self
            .call(
                Method::POST,
                "/load_balancers",
                Some(&json!({
                    "name": name,
                    "location": spec.location,
                    "load_balancer_type": spec.load_balancer_type,
                    "algorithm": { "type": "round_robin" },
                    "services": [service],
                    "targets": targets,
                    "labels": { RESOURCE_LABEL: resource_id.to_string() },
                })),
            )
            .await?;
        self.wait_actions(
            response["actions"]
                .as_array()
                .map_or(&[], std::vec::Vec::as_slice),
        )
        .await?;
        let id = response["load_balancer"]["id"]
            .as_u64()
            .ok_or_else(|| ProviderError::safe("Hetzner load balancer response has no ID"))?;
        Ok(id.to_string())
    }

    async fn delete_load_balancer(
        &self,
        resource_id: Uuid,
        provider_id: &str,
    ) -> Result<(), ProviderError> {
        let id = provider_id
            .parse::<u64>()
            .map_err(|_| ProviderError::safe("Hetzner load balancer ID must be numeric"))?;
        let (_, response) = self
            .call(Method::GET, &format!("/load_balancers/{id}"), None)
            .await?;
        Self::assert_owned(&response["load_balancer"], resource_id)?;
        let (_, response) = self
            .call(Method::DELETE, &format!("/load_balancers/{id}"), None)
            .await?;
        if let Some(action_id) = response["action"]["id"].as_u64() {
            self.wait_action(action_id).await?;
        }
        Ok(())
    }

    async fn ensure_placement_group(
        &self,
        resource_id: Uuid,
        name: &str,
    ) -> Result<String, ProviderError> {
        let valid_name = |value: &str| {
            !value.is_empty()
                && value.len() <= 63
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
                && value.as_bytes()[0].is_ascii_alphanumeric()
                && value.as_bytes()[value.len() - 1].is_ascii_alphanumeric()
        };
        if !valid_name(name) {
            return Err(ProviderError::safe(
                "placement group name must use lowercase letters, digits and hyphens",
            ));
        }

        if let Some(group) = self.find_placement_group(resource_id).await? {
            let id = group["id"]
                .as_u64()
                .ok_or_else(|| ProviderError::safe("Hetzner placement group has no ID"))?;
            let (_, response) = self
                .call(Method::GET, &format!("/placement_groups/{id}"), None)
                .await?;
            let group = &response["placement_group"];
            Self::assert_owned(group, resource_id)?;
            if group["type"].as_str() != Some("spread") {
                return Err(ProviderError::safe(
                    "Hetzner placement group type cannot be reconciled to spread",
                ));
            }
            if group["name"].as_str() != Some(name) {
                self.call(
                    Method::PUT,
                    &format!("/placement_groups/{id}"),
                    Some(&json!({ "name": name })),
                )
                .await?;
            }
            return Ok(id.to_string());
        }

        let (_, response) = self
            .call(
                Method::POST,
                "/placement_groups",
                Some(&json!({
                    "name": name,
                    "type": "spread",
                    "labels": { RESOURCE_LABEL: resource_id.to_string() },
                })),
            )
            .await?;
        let id = response["placement_group"]["id"]
            .as_u64()
            .ok_or_else(|| ProviderError::safe("Hetzner placement group response has no ID"))?;
        Ok(id.to_string())
    }

    async fn delete_placement_group(
        &self,
        resource_id: Uuid,
        provider_id: &str,
    ) -> Result<(), ProviderError> {
        let id = provider_id
            .parse::<u64>()
            .map_err(|_| ProviderError::safe("Hetzner placement group ID must be numeric"))?;
        let (_, response) = self
            .call(Method::GET, &format!("/placement_groups/{id}"), None)
            .await?;
        Self::assert_owned(&response["placement_group"], resource_id)?;
        self.call(Method::DELETE, &format!("/placement_groups/{id}"), None)
            .await?;
        Ok(())
    }

    async fn apply_firewall(
        &self,
        resource_id: Uuid,
        provider_id: Option<&str>,
        rules: &[FirewallRule],
    ) -> Result<String, ProviderError> {
        let normalized = Self::firewall_rules(rules)?;
        let (id, action_ids) = if let Some(provider_id) = provider_id {
            let id = provider_id
                .parse::<u64>()
                .map_err(|_| ProviderError::safe("Hetzner firewall ID must be numeric"))?;
            let (_, response) = self
                .call(Method::GET, &format!("/firewalls/{id}"), None)
                .await?;
            Self::assert_owned(&response["firewall"], resource_id)?;
            let (_, response) = self
                .call(
                    Method::POST,
                    &format!("/firewalls/{id}/actions/set_rules"),
                    Some(&json!({ "rules": normalized })),
                )
                .await?;
            (
                id,
                response["actions"].as_array().cloned().unwrap_or_default(),
            )
        } else {
            let name = format!("opngw-{}", &resource_id.to_string()[..8]);
            let (_, response) = self
                .call(
                    Method::POST,
                    "/firewalls",
                    Some(&json!({
                        "name": name,
                        "labels": { RESOURCE_LABEL: resource_id.to_string() },
                        "rules": normalized,
                    })),
                )
                .await?;
            let id = response["firewall"]["id"]
                .as_u64()
                .ok_or_else(|| ProviderError::safe("Hetzner firewall response has no ID"))?;
            (
                id,
                response["actions"].as_array().cloned().unwrap_or_default(),
            )
        };
        for action in action_ids {
            if let Some(action_id) = action["id"].as_u64() {
                self.wait_action(action_id).await?;
            }
        }
        Ok(id.to_string())
    }

    async fn reserve_floating_ip(
        &self,
        resource_id: Uuid,
        location: &str,
    ) -> Result<(String, String), ProviderError> {
        if let Some(item) = self.find_floating_ip(resource_id).await? {
            let id = item["id"]
                .as_u64()
                .ok_or_else(|| ProviderError::safe("Hetzner floating IP has no ID"))?;
            let ip = item["ip"].as_str().ok_or_else(|| {
                ProviderError::safe("Hetzner floating IP response has no address")
            })?;
            return Ok((id.to_string(), ip.to_owned()));
        }
        let payload = json!({
            "type": "ipv4",
            "home_location": location,
            "description": format!("opngw managed floating IP {}", resource_id),
            "labels": { RESOURCE_LABEL: resource_id.to_string() },
        });
        let (_, response) = self
            .call(Method::POST, "/floating_ips", Some(&payload))
            .await?;
        if let Some(action_id) = response["action"]["id"].as_u64() {
            self.wait_action(action_id).await?;
        }
        let item = &response["floating_ip"];
        let id = item["id"]
            .as_u64()
            .ok_or_else(|| ProviderError::safe("Hetzner floating IP response has no ID"))?;
        let ip = item["ip"]
            .as_str()
            .ok_or_else(|| ProviderError::safe("Hetzner floating IP response has no address"))?;
        Ok((id.to_string(), ip.to_owned()))
    }

    async fn release_floating_ip(
        &self,
        resource_id: Uuid,
        provider_id: &str,
    ) -> Result<(), ProviderError> {
        let id = provider_id
            .parse::<u64>()
            .map_err(|_| ProviderError::safe("Hetzner floating IP ID must be numeric"))?;
        let (_, response) = self
            .call(Method::GET, &format!("/floating_ips/{id}"), None)
            .await?;
        Self::assert_owned(&response["floating_ip"], resource_id)?;
        self.call(Method::DELETE, &format!("/floating_ips/{id}"), None)
            .await?;
        Ok(())
    }
}
