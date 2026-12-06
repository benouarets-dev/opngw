//! Docker provider over the local Engine socket (ADR-0119 §1): opngw nodes as containers on the
//! control plane host. Single host, so it suits labs and small installations.
//!
//! Every container and volume carries `com.opngw.resource`; only labelled containers are listed,
//! and deletion checks the label against the resource ID first.

use std::path::PathBuf;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, StatusCode, header};
use hyper_util::rt::TokioIo;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    BootstrapFile, FirewallRule, InfrastructureProvider, LoadBalancerSpec, Machine, MachineSpec,
    MachineStatus, NetworkSpec, ProviderError, ProviderKind, ProviderRecord,
};

/// Engine API version; v1.43 is Docker 24 and later.
const API: &str = "/v1.43";
/// Label with the opngw resource ID of a container or volume.
pub const RESOURCE_LABEL: &str = "com.opngw.resource";
/// Label with the node role.
pub const ROLE_LABEL: &str = "com.opngw.role";
/// Label with the size preset.
const SIZE_LABEL: &str = "com.opngw.size";
/// Non-root user of the opngw images (distroless `nonroot`).
const NODE_UID: u32 = 65532;
const MAX_RESPONSE: usize = 8 * 1024 * 1024;
/// Pull progress of a large image is long; it is drained, not parsed.
const MAX_PULL_RESPONSE: usize = 64 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(60);
const PULL_TIMEOUT: Duration = Duration::from_secs(600);

/// Size presets: memory in bytes, CPUs in billionths and the form label.
const SIZES: [(&str, i64, i64, &str); 3] = [
    (
        "small",
        512 * 1024 * 1024,
        500_000_000,
        "small (512 MiB, 0.5 CPU)",
    ),
    (
        "medium",
        1024 * 1024 * 1024,
        1_000_000_000,
        "medium (1 GiB, 1 CPU)",
    ),
    (
        "large",
        2048 * 1024 * 1024,
        2_000_000_000,
        "large (2 GiB, 2 CPU)",
    ),
];

#[derive(Debug, Default, Deserialize)]
struct Settings {
    socket_path: Option<String>,
    network: Option<String>,
    docker_gid: Option<u32>,
    #[serde(default)]
    allow_runner: bool,
}

/// Docker Engine adapter over a Unix socket.
#[derive(Debug, Clone)]
pub struct DockerProvider {
    socket: PathBuf,
    network: String,
    docker_gid: Option<u32>,
    allow_runner: bool,
}

/// The size presets and the only location, for the platform form.
#[must_use]
pub fn catalog() -> super::ProviderCatalog {
    super::ProviderCatalog {
        locations: vec![super::CatalogOption {
            value: "local".into(),
            label: "Control plane host".into(),
        }],
        server_types: SIZES
            .iter()
            .map(|(name, _, _, label)| super::CatalogOption {
                value: (*name).to_owned(),
                label: (*label).to_owned(),
            })
            .collect(),
        ..super::ProviderCatalog::default()
    }
}

impl DockerProvider {
    /// Opens a Docker provider record (no credentials).
    ///
    /// # Errors
    ///
    /// The record is no Docker provider or its settings are invalid.
    pub fn from_record(record: &ProviderRecord) -> Result<Self, ProviderError> {
        if record.kind != ProviderKind::Docker {
            return Err(ProviderError::safe("provider record is not Docker"));
        }
        let settings: Settings = serde_json::from_value(record.settings.clone())
            .map_err(|_| ProviderError::safe("Docker provider settings are invalid"))?;
        let socket = settings
            .socket_path
            .unwrap_or_else(|| "/var/run/docker.sock".to_owned());
        if !socket.starts_with('/') {
            return Err(ProviderError::safe(
                "Docker socket_path must be an absolute path",
            ));
        }
        let network = settings.network.unwrap_or_else(|| "opngw_opngw".to_owned());
        if !valid_name(&network) {
            return Err(ProviderError::safe("Docker network name is invalid"));
        }
        Ok(Self {
            socket: PathBuf::from(socket),
            network,
            docker_gid: settings.docker_gid,
            allow_runner: settings.allow_runner,
        })
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<(Bytes, &'static str)>,
        limit: usize,
        timeout: Duration,
    ) -> Result<(StatusCode, Bytes), ProviderError> {
        let exchange = async {
            let stream = tokio::net::UnixStream::connect(&self.socket)
                .await
                .map_err(|_| ProviderError::safe("cannot connect to the Docker socket"))?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(|_| ProviderError::safe("Docker socket handshake failed"))?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            let mut builder = Request::builder()
                .method(method)
                .uri(format!("{API}{path}"))
                .header(header::HOST, "docker");
            let body = match body {
                Some((bytes, content_type)) => {
                    builder = builder.header(header::CONTENT_TYPE, content_type);
                    Full::new(bytes)
                }
                None => Full::new(Bytes::new()),
            };
            let request = builder
                .body(body)
                .map_err(|_| ProviderError::safe("invalid Docker request"))?;
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| ProviderError::safe("Docker request failed"))?;
            let status = response.status();
            let bytes = Limited::new(response.into_body(), limit)
                .collect()
                .await
                .map_err(|_| ProviderError::safe("Docker response is too large or broken"))?
                .to_bytes();
            Ok((status, bytes))
        };
        tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| ProviderError::safe("Docker request timed out"))?
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(StatusCode, Value), ProviderError> {
        let body = body.map(|value| (Bytes::from(value.to_string()), "application/json"));
        let (status, bytes) = self
            .request(method, path, body, MAX_RESPONSE, TIMEOUT)
            .await?;
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        Ok((status, value))
    }

    /// Fails with Docker's message unless `status` is a success.
    fn check(status: StatusCode, value: &Value, what: &str) -> Result<(), ProviderError> {
        if status.is_success() || status == StatusCode::NOT_MODIFIED {
            return Ok(());
        }
        let message: String = value["message"]
            .as_str()
            .unwrap_or_default()
            .chars()
            .take(200)
            .collect();
        Err(ProviderError::safe(format!(
            "Docker {what} failed ({status}): {message}"
        )))
    }

    async fn ensure_image(&self, image: &str) -> Result<(), ProviderError> {
        let encoded = utf8_percent_encode(image, NON_ALPHANUMERIC).to_string();
        let (status, _) = self
            .call(Method::GET, &format!("/images/{encoded}/json"), None)
            .await?;
        if status.is_success() {
            return Ok(());
        }
        let (status, bytes) = self
            .request(
                Method::POST,
                &format!("/images/create?fromImage={encoded}"),
                None,
                MAX_PULL_RESPONSE,
                PULL_TIMEOUT,
            )
            .await?;
        // The pull answers 200 and reports a failure in its last progress message.
        let tail = String::from_utf8_lossy(&bytes[bytes.len().saturating_sub(4096)..]).into_owned();
        if !status.is_success() || tail.contains("\"error\"") {
            return Err(ProviderError::safe(format!(
                "Docker cannot pull the node image {image}"
            )));
        }
        Ok(())
    }

    async fn remove(&self, container: Option<&str>, volume: &str) {
        if let Some(container) = container {
            let _ = self
                .call(
                    Method::DELETE,
                    &format!("/containers/{container}?force=true"),
                    None,
                )
                .await;
        }
        let _ = self
            .call(Method::DELETE, &format!("/volumes/{volume}"), None)
            .await;
    }

    fn machine(value: &Value, network: &str) -> Machine {
        let labels: std::collections::BTreeMap<String, String> = value["Config"]["Labels"]
            .as_object()
            .or_else(|| value["Labels"].as_object())
            .map_or_default(|labels| {
                labels
                    .iter()
                    .filter_map(|(key, value)| Some((key.clone(), value.as_str()?.to_owned())))
                    .collect()
            });
        let state = value["State"]["Status"]
            .as_str()
            .or_else(|| value["State"].as_str())
            .unwrap_or_default();
        let status = match state {
            "created" | "restarting" => MachineStatus::Provisioning,
            "running" => MachineStatus::Running,
            "paused" | "exited" => MachineStatus::Stopped,
            "removing" => MachineStatus::Deleting,
            _ => MachineStatus::Error,
        };
        let name = value["Name"]
            .as_str()
            .or_else(|| value["Names"][0].as_str())
            .unwrap_or_default()
            .trim_start_matches('/')
            .to_owned();
        Machine {
            id: value["Id"].as_str().unwrap_or_default().to_owned(),
            name,
            location: "local".to_owned(),
            size: labels.get(SIZE_LABEL).cloned().unwrap_or_default(),
            status,
            public_ipv4: None,
            private_ipv4: value["NetworkSettings"]["Networks"][network]["IPAddress"]
                .as_str()
                .filter(|ip| !ip.is_empty())
                .map(str::to_owned),
            labels,
        }
    }

    fn unsupported<T>() -> Result<T, ProviderError> {
        Err(ProviderError::safe(
            "this operation is not supported by the Docker provider",
        ))
    }
}

/// Docker object names opngw creates: `a-z`, `0-9`, `-`, `_`, `.`; 1–63 characters.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// A ustar archive of `files`, owned by the node user with mode `0600`.
#[must_use]
pub fn tar(files: &[BootstrapFile]) -> Vec<u8> {
    let mut out = Vec::new();
    for file in files {
        let mut header = [0_u8; 512];
        let name = file.path.as_bytes();
        header[..name.len()].copy_from_slice(name);
        let octal = |field: &mut [u8], value: u64| {
            let text = format!("{value:0width$o}\0", width = field.len() - 1);
            field.copy_from_slice(text.as_bytes());
        };
        octal(&mut header[100..108], 0o600);
        octal(&mut header[108..116], u64::from(NODE_UID));
        octal(&mut header[116..124], u64::from(NODE_UID));
        octal(&mut header[124..136], file.content.len() as u64);
        octal(&mut header[136..148], 0);
        header[148..156].fill(b' ');
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let sum: u32 = header.iter().map(|b| u32::from(*b)).sum();
        let text = format!("{sum:06o}\0 ");
        header[148..156].copy_from_slice(text.as_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(file.content.as_bytes());
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

#[async_trait::async_trait]
impl InfrastructureProvider for DockerProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Docker
    }

    #[allow(clippy::too_many_lines)] // One linear sequence of Engine calls with its rollback.
    async fn create_machine(
        &self,
        resource_id: Uuid,
        spec: &MachineSpec,
    ) -> Result<Machine, ProviderError> {
        let Some(bootstrap) = &spec.bootstrap else {
            return Err(ProviderError::safe(
                "the Docker provider only runs opngw nodes (bootstrap missing)",
            ));
        };
        if !valid_name(&spec.name) {
            return Err(ProviderError::safe("machine name is invalid"));
        }
        if bootstrap.role == opngw_core::NodeRole::Runner && !self.allow_runner {
            return Err(ProviderError::safe(
                "runner containers need allow_runner in the Docker provider settings",
            ));
        }
        if !matches!(
            bootstrap.role,
            opngw_core::NodeRole::Gateway
                | opngw_core::NodeRole::Edge
                | opngw_core::NodeRole::Runner
        ) {
            return Err(ProviderError::safe(
                "the Docker provider creates gateways, edges and runners",
            ));
        }
        if !bootstrap.files.iter().all(BootstrapFile::valid_path)
            || !bootstrap.state_dir.starts_with('/')
        {
            return Err(ProviderError::safe("node bootstrap files are invalid"));
        }
        let (size, memory, cpus, _) = SIZES
            .iter()
            .find(|(name, ..)| *name == spec.size)
            .copied()
            .ok_or_else(|| ProviderError::safe("size must be small, medium or large"))?;
        let name = format!("opngw-node-{}", spec.name);
        let labels = json!({
            RESOURCE_LABEL: resource_id.to_string(),
            ROLE_LABEL: bootstrap.role.as_str(),
            SIZE_LABEL: size,
        });
        self.ensure_image(&bootstrap.image).await?;
        let (status, value) = self
            .call(
                Method::POST,
                "/volumes/create",
                Some(&json!({ "Name": name, "Labels": labels })),
            )
            .await?;
        Self::check(status, &value, "volume create")?;

        let mut binds = vec![format!("{name}:{}", bootstrap.state_dir)];
        let mut group_add = Vec::new();
        if bootstrap.role == opngw_core::NodeRole::Runner {
            binds.push("/var/run/docker.sock:/var/run/docker.sock".to_owned());
            if let Some(gid) = self.docker_gid {
                group_add.push(gid.to_string());
            }
        }
        let mut container = json!({
            "Image": bootstrap.image,
            "Hostname": spec.name,
            "Env": bootstrap
                .env
                .iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect::<Vec<_>>(),
            "Labels": labels,
            "HostConfig": {
                "Binds": binds,
                "GroupAdd": group_add,
                "ReadonlyRootfs": true,
                "CapDrop": ["ALL"],
                "SecurityOpt": ["no-new-privileges:true"],
                "RestartPolicy": { "Name": "unless-stopped" },
                "NetworkMode": self.network,
                "Memory": memory,
                "NanoCpus": cpus,
                "Tmpfs": { "/tmp": "rw,noexec,nosuid,size=64m" },
            },
            "NetworkingConfig": {
                "EndpointsConfig": { self.network.clone(): { "Aliases": [spec.name] } },
            },
        });
        if !bootstrap.command.is_empty() {
            container["Cmd"] = json!(bootstrap.command);
        }
        let (status, value) = self
            .call(
                Method::POST,
                &format!("/containers/create?name={name}"),
                Some(&container),
            )
            .await?;
        if let Err(error) = Self::check(status, &value, "container create") {
            self.remove(None, &name).await;
            return Err(error);
        }
        let id = value["Id"].as_str().unwrap_or_default().to_owned();
        if !valid_name(&id) {
            self.remove(None, &name).await;
            return Err(ProviderError::safe("Docker returned no container ID"));
        }
        let path = utf8_percent_encode(&bootstrap.state_dir, NON_ALPHANUMERIC).to_string();
        let upload = self
            .request(
                Method::PUT,
                &format!("/containers/{id}/archive?path={path}"),
                Some((Bytes::from(tar(&bootstrap.files)), "application/x-tar")),
                MAX_RESPONSE,
                TIMEOUT,
            )
            .await;
        let started = match upload {
            Ok((status, _)) if status.is_success() => {
                let (status, value) = self
                    .call(Method::POST, &format!("/containers/{id}/start"), None)
                    .await?;
                Self::check(status, &value, "container start")
            }
            Ok((status, _)) => Err(ProviderError::safe(format!(
                "Docker cannot write the node configuration ({status})"
            ))),
            Err(error) => Err(error),
        };
        if let Err(error) = started {
            self.remove(Some(&id), &name).await;
            return Err(error);
        }
        let (status, value) = self
            .call(Method::GET, &format!("/containers/{id}/json"), None)
            .await?;
        Self::check(status, &value, "container inspect")?;
        Ok(Self::machine(&value, &self.network))
    }

    async fn list_machines(&self) -> Result<Vec<Machine>, ProviderError> {
        let filters = utf8_percent_encode(
            &json!({ "label": [RESOURCE_LABEL] }).to_string(),
            NON_ALPHANUMERIC,
        )
        .to_string();
        let (status, value) = self
            .call(
                Method::GET,
                &format!("/containers/json?all=true&filters={filters}"),
                None,
            )
            .await?;
        Self::check(status, &value, "container list")?;
        let containers = value
            .as_array()
            .ok_or_else(|| ProviderError::safe("Docker container list is invalid"))?;
        Ok(containers
            .iter()
            .map(|container| Self::machine(container, &self.network))
            .collect())
    }

    async fn delete_machine(
        &self,
        resource_id: Uuid,
        provider_id: &str,
    ) -> Result<(), ProviderError> {
        if !valid_name(provider_id) {
            return Err(ProviderError::safe("Docker container ID is invalid"));
        }
        let (status, value) = self
            .call(
                Method::GET,
                &format!("/containers/{provider_id}/json"),
                None,
            )
            .await?;
        if status.is_success() {
            if value["Config"]["Labels"][RESOURCE_LABEL].as_str()
                != Some(resource_id.to_string().as_str())
            {
                return Err(ProviderError::safe(
                    "Docker container is not owned by this opngw resource ID",
                ));
            }
            let (status, value) = self
                .call(
                    Method::DELETE,
                    &format!("/containers/{provider_id}?force=true"),
                    None,
                )
                .await?;
            if status != StatusCode::NOT_FOUND {
                Self::check(status, &value, "container delete")?;
            }
        } else if status != StatusCode::NOT_FOUND {
            Self::check(status, &value, "container inspect")?;
        }
        // The volume goes with its resource ID, also after the container is already gone.
        let filters = utf8_percent_encode(
            &json!({ "label": [format!("{RESOURCE_LABEL}={resource_id}")] }).to_string(),
            NON_ALPHANUMERIC,
        )
        .to_string();
        let (status, value) = self
            .call(Method::GET, &format!("/volumes?filters={filters}"), None)
            .await?;
        Self::check(status, &value, "volume list")?;
        for volume in value["Volumes"].as_array().into_iter().flatten() {
            let Some(name) = volume["Name"].as_str().filter(|name| valid_name(name)) else {
                continue;
            };
            let (status, value) = self
                .call(Method::DELETE, &format!("/volumes/{name}"), None)
                .await?;
            if status != StatusCode::NOT_FOUND {
                Self::check(status, &value, "volume delete")?;
            }
        }
        Ok(())
    }

    async fn ensure_network(&self, _: Uuid, _: &NetworkSpec) -> Result<String, ProviderError> {
        Self::unsupported()
    }

    async fn delete_network(&self, _: Uuid, _: &str) -> Result<(), ProviderError> {
        Self::unsupported()
    }

    async fn ensure_load_balancer(
        &self,
        _: Uuid,
        _: &LoadBalancerSpec,
    ) -> Result<String, ProviderError> {
        Self::unsupported()
    }

    async fn delete_load_balancer(&self, _: Uuid, _: &str) -> Result<(), ProviderError> {
        Self::unsupported()
    }

    async fn ensure_placement_group(&self, _: Uuid, _: &str) -> Result<String, ProviderError> {
        Self::unsupported()
    }

    async fn delete_placement_group(&self, _: Uuid, _: &str) -> Result<(), ProviderError> {
        Self::unsupported()
    }

    async fn apply_firewall(
        &self,
        _: Uuid,
        _: Option<&str>,
        _: &[FirewallRule],
    ) -> Result<String, ProviderError> {
        Self::unsupported()
    }

    async fn reserve_floating_ip(
        &self,
        _: Uuid,
        _: &str,
    ) -> Result<(String, String), ProviderError> {
        Self::unsupported()
    }

    async fn release_floating_ip(&self, _: Uuid, _: &str) -> Result<(), ProviderError> {
        Self::unsupported()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::too_many_lines)]

    use std::sync::{Arc, Mutex};

    use http_body_util::BodyExt;
    use hyper::body::Incoming;
    use hyper::service::service_fn;

    use super::*;
    use crate::providers::NodeBootstrap;

    type Calls = Arc<Mutex<Vec<(String, String, Vec<u8>)>>>;

    /// A fake Engine on a Unix socket: records requests and answers like Docker for one
    /// container `abc123` labelled with `owner`.
    fn engine(owner: Uuid) -> (PathBuf, Calls) {
        let path = std::env::temp_dir().join(format!("opngw-docker-{}.sock", Uuid::now_v7()));
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let calls: Calls = Arc::default();
        let recorded = Arc::clone(&calls);
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let calls = Arc::clone(&recorded);
                tokio::spawn(async move {
                    let service = service_fn(move |request: Request<Incoming>| {
                        let calls = Arc::clone(&calls);
                        async move {
                            let method = request.method().to_string();
                            let uri = request.uri().to_string();
                            let body = request.into_body().collect().await.unwrap().to_bytes();
                            calls.lock().unwrap().push((
                                method.clone(),
                                uri.clone(),
                                body.to_vec(),
                            ));
                            let path = uri.trim_start_matches(API);
                            let labels = json!({ RESOURCE_LABEL: owner.to_string() });
                            let (status, body) = match (method.as_str(), path) {
                                ("GET", p) if p.starts_with("/images/") => {
                                    (StatusCode::NOT_FOUND, json!({"message": "no such image"}))
                                }
                                ("POST", p) if p.starts_with("/images/create") => {
                                    (StatusCode::OK, json!({"status": "Downloaded"}))
                                }
                                ("POST", "/volumes/create") => (StatusCode::CREATED, json!({})),
                                ("POST", p) if p.starts_with("/containers/create") => {
                                    (StatusCode::CREATED, json!({"Id": "abc123"}))
                                }
                                ("PUT", p) if p.starts_with("/containers/abc123/archive") => {
                                    (StatusCode::OK, Value::Null)
                                }
                                ("POST", "/containers/abc123/start") => {
                                    (StatusCode::NO_CONTENT, Value::Null)
                                }
                                ("GET", "/containers/abc123/json") => (
                                    StatusCode::OK,
                                    json!({
                                        "Id": "abc123",
                                        "Name": "/opngw-node-gw-1",
                                        "State": {"Status": "running"},
                                        "Config": {"Labels": labels},
                                        "NetworkSettings": {"Networks": {"opngw_opngw": {"IPAddress": "172.18.0.9"}}},
                                    }),
                                ),
                                ("GET", p) if p.starts_with("/containers/json") => (
                                    StatusCode::OK,
                                    json!([{"Id": "abc123", "Names": ["/opngw-node-gw-1"], "State": "exited", "Labels": labels}]),
                                ),
                                ("DELETE", p) if p.starts_with("/containers/abc123") => {
                                    (StatusCode::NO_CONTENT, Value::Null)
                                }
                                ("GET", p) if p.starts_with("/volumes?") => (
                                    StatusCode::OK,
                                    json!({"Volumes": [{"Name": "opngw-node-gw-1"}]}),
                                ),
                                ("DELETE", p) if p.starts_with("/volumes/") => {
                                    (StatusCode::NO_CONTENT, Value::Null)
                                }
                                _ => (StatusCode::NOT_FOUND, json!({"message": "not found"})),
                            };
                            let body = if body.is_null() {
                                Bytes::new()
                            } else {
                                Bytes::from(body.to_string())
                            };
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(status)
                                    .body(Full::new(body))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        (path, calls)
    }

    fn record(socket: &std::path::Path, allow_runner: bool) -> ProviderRecord {
        let now = crate::clock::now();
        ProviderRecord {
            id: Uuid::now_v7(),
            name: "local".into(),
            kind: ProviderKind::Docker,
            settings: json!({
                "socket_path": socket.to_str().unwrap(),
                "allow_runner": allow_runner,
                "sync_endpoint": "https://control:8444",
            }),
            credentials_secret_id: None,
            created_at: now,
            updated_at: now,
        }
    }

    fn spec(role: opngw_core::NodeRole) -> MachineSpec {
        MachineSpec {
            name: "gw-1".into(),
            location: "local".into(),
            size: "small".into(),
            image: String::new(),
            network_id: None,
            firewall_id: None,
            placement_group_id: None,
            bootstrap: Some(NodeBootstrap {
                role,
                image: "opngw/gateway:local".into(),
                state_dir: "/var/lib/opngw".into(),
                env: [("OPNGW_SETUP_KEY".to_owned(), "opngw_setup_x".to_owned())].into(),
                command: vec!["--config".into(), "/var/lib/opngw/node.toml".into()],
                files: vec![BootstrapFile {
                    path: "node.toml".into(),
                    content: "[sync]\n".into(),
                }],
            }),
            user_data: None,
        }
    }

    #[tokio::test]
    async fn creates_a_hardened_labelled_container_with_its_configuration() {
        let owner = Uuid::now_v7();
        let (socket, calls) = engine(owner);
        let provider = DockerProvider::from_record(&record(&socket, false)).unwrap();
        let machine = provider
            .create_machine(owner, &spec(opngw_core::NodeRole::Gateway))
            .await
            .unwrap();
        assert_eq!(machine.id, "abc123");
        assert_eq!(machine.name, "opngw-node-gw-1");
        assert_eq!(machine.status, MachineStatus::Running);
        assert_eq!(machine.private_ipv4.as_deref(), Some("172.18.0.9"));

        let calls = calls.lock().unwrap().clone();
        let paths: Vec<_> = calls.iter().map(|(m, p, _)| format!("{m} {p}")).collect();
        assert!(
            paths[1].starts_with("POST /v1.43/images/create?fromImage=opngw%2Fgateway%3Alocal")
        );
        let (_, _, body) = calls
            .iter()
            .find(|(_, p, _)| p.contains("/containers/create"))
            .unwrap();
        let body: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(body["Labels"][RESOURCE_LABEL], owner.to_string());
        assert_eq!(body["HostConfig"]["ReadonlyRootfs"], true);
        assert_eq!(body["HostConfig"]["CapDrop"], json!(["ALL"]));
        assert_eq!(body["HostConfig"]["NetworkMode"], "opngw_opngw");
        assert_eq!(
            body["HostConfig"]["Binds"],
            json!(["opngw-node-gw-1:/var/lib/opngw"])
        );
        assert_eq!(body["Env"], json!(["OPNGW_SETUP_KEY=opngw_setup_x"]));
        let (_, _, archive) = calls
            .iter()
            .find(|(_, p, _)| p.contains("/archive?path=%2Fvar%2Flib%2Fopngw"))
            .unwrap();
        assert_eq!(&archive[..9], b"node.toml");
        assert!(paths.last().unwrap().ends_with("/containers/abc123/json"));
    }

    #[tokio::test]
    async fn runners_need_the_opt_in_and_get_the_socket() {
        let owner = Uuid::now_v7();
        let (socket, calls) = engine(owner);
        let refused = DockerProvider::from_record(&record(&socket, false))
            .unwrap()
            .create_machine(owner, &spec(opngw_core::NodeRole::Runner))
            .await
            .unwrap_err();
        assert!(refused.to_string().contains("allow_runner"));
        assert!(calls.lock().unwrap().is_empty());

        DockerProvider::from_record(&record(&socket, true))
            .unwrap()
            .create_machine(owner, &spec(opngw_core::NodeRole::Runner))
            .await
            .unwrap();
        let calls = calls.lock().unwrap().clone();
        let (_, _, body) = calls
            .iter()
            .find(|(_, p, _)| p.contains("/containers/create"))
            .unwrap();
        let body: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(
            body["HostConfig"]["Binds"][1],
            "/var/run/docker.sock:/var/run/docker.sock"
        );
    }

    #[tokio::test]
    async fn lists_and_deletes_only_owned_containers() {
        let owner = Uuid::now_v7();
        let (socket, calls) = engine(owner);
        let provider = DockerProvider::from_record(&record(&socket, false)).unwrap();
        let machines = provider.list_machines().await.unwrap();
        assert_eq!(machines.len(), 1);
        assert_eq!(machines[0].status, MachineStatus::Stopped);
        assert_eq!(machines[0].labels[RESOURCE_LABEL], owner.to_string());

        let foreign = provider
            .delete_machine(Uuid::now_v7(), "abc123")
            .await
            .unwrap_err();
        assert!(foreign.to_string().contains("not owned"));
        assert!(!calls.lock().unwrap().iter().any(|(m, _, _)| m == "DELETE"));
        provider.delete_machine(owner, "abc123").await.unwrap();
        let deletes: Vec<_> = calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, _, _)| m == "DELETE")
            .map(|(_, p, _)| p.clone())
            .collect();
        assert_eq!(
            deletes,
            [
                "/v1.43/containers/abc123?force=true",
                "/v1.43/volumes/opngw-node-gw-1"
            ]
        );
        assert!(provider.delete_machine(owner, "../x").await.is_err());
    }

    #[test]
    fn tar_headers_carry_owner_mode_and_checksum() {
        let archive = tar(&[BootstrapFile {
            path: "node.toml".into(),
            content: "abc".into(),
        }]);
        assert_eq!(archive.len(), 512 + 512 + 1024);
        assert_eq!(&archive[100..107], b"0000600");
        assert_eq!(&archive[108..115], b"0177774");
        assert_eq!(&archive[124..135], b"00000000003");
        let mut header = archive[..512].to_vec();
        let stored =
            u32::from_str_radix(std::str::from_utf8(&header[148..154]).unwrap(), 8).unwrap();
        header[148..156].fill(b' ');
        assert_eq!(stored, header.iter().map(|b| u32::from(*b)).sum::<u32>());
        assert_eq!(&archive[512..515], b"abc");
    }

    #[test]
    fn settings_are_checked() {
        let mut bad = record(std::path::Path::new("relative.sock"), false);
        assert!(DockerProvider::from_record(&bad).is_err());
        bad.settings = json!({"network": "bad name"});
        assert!(DockerProvider::from_record(&bad).is_err());
        assert_eq!(catalog().server_types.len(), 3);
    }
}
