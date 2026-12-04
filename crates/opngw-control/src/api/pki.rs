//! Own certificate authority (PLAN §7, ADR-0012): setup, tenant certificates, revocation, CRLs.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use opngw_pki::ocsp::{self, CertStatus, ErrorStatus};
use opngw_pki::{
    Authority, KeyAlgorithm, KeySource, LeafRequest, PkiError, Profile, Revocation, export,
};
use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::audit::AuditEntry;
use crate::clock;
use crate::domain::{Permission, Scope};
use crate::store::{StoredCa, StoredCert};

/// CA used for certificates of targets and the gateway's client certificates.
pub const TENANT_CA: &str = "tenant";
/// CA for node certificates.
pub const INFRA_CA: &str = "infra";
/// Root CA.
pub const ROOT_CA: &str = "root";

impl From<PkiError> for ApiError {
    fn from(err: PkiError) -> Self {
        match err {
            PkiError::Invalid(message) | PkiError::Export(message) => Self::bad_request(message),
            other => {
                tracing::error!(error = %other, "pki failure");
                Self::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "internal error",
                )
            }
        }
    }
}

/// A certificate authority.
#[derive(Serialize, ToSchema)]
pub struct AuthorityInfo {
    /// `root`, `infra` or `tenant`.
    pub id: String,
    /// Parent CA.
    pub parent_id: Option<String>,
    /// Subject.
    pub subject: String,
    /// Expiry.
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
    /// Whether the private key is still in the control plane.
    pub key_online: bool,
    /// While offline: next update of the stored CRL (bring the key online before it).
    #[serde(with = "time::serde::rfc3339::option")]
    pub offline_crl_next_update: Option<OffsetDateTime>,
    /// Certificate (PEM).
    pub pem: String,
}

/// Validity of the root CRL signed when the root key goes offline.
const OFFLINE_CRL_HOURS: i64 = 24 * 365;
/// Minimum length of the password protecting the exported root key.
const MIN_ROOT_PASSWORD: usize = 12;

/// Request to take the root key offline.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OfflineRequest {
    /// Password for the PKCS#12 export (at least 12 characters).
    pub password: String,
}

/// The exported root key – the only copy once the call succeeded.
#[derive(Serialize, ToSchema)]
pub struct OfflineRoot {
    /// PKCS#12 with root certificate and key, base64.
    pub pkcs12_base64: String,
    /// Next update of the root CRL signed now; bring the key online before.
    #[serde(with = "time::serde::rfc3339")]
    pub crl_next_update: OffsetDateTime,
}

/// Request to bring the root key online again.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OnlineRequest {
    /// PKCS#12 from the offline export, base64.
    pub pkcs12_base64: String,
    /// Its password.
    pub password: String,
}

fn crl_next_update(der: &[u8]) -> Option<OffsetDateTime> {
    x509_parser::parse_x509_crl(der)
        .ok()
        .and_then(|(_, crl)| crl.next_update().map(|t| t.to_datetime()))
}

/// State of the PKI.
#[derive(Serialize, ToSchema)]
pub struct PkiInfo {
    /// Whether a master key is configured (`[pki]`).
    pub configured: bool,
    /// CAs, root first; empty until the setup.
    pub authorities: Vec<AuthorityInfo>,
    /// Whether the ACME client is configured (`[acme]`).
    pub acme: bool,
}

/// A certificate as listed (no private key – leaf keys are never stored).
#[derive(Serialize, ToSchema)]
pub struct CertificateInfo {
    /// Serial (hex).
    pub serial: String,
    /// `server`, `client` or `node`.
    pub profile: String,
    /// Common name.
    pub common_name: String,
    /// Subject alternative names.
    pub names: Vec<String>,
    /// Expiry.
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
    /// Issue time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Revocation time.
    #[serde(with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
}

/// Request for a tenant certificate.
#[derive(Deserialize, ToSchema)]
pub struct CertificateRequest {
    /// `server` (targets) or `client` (consumers).
    #[schema(value_type = String)]
    pub profile: Profile,
    /// Common name.
    pub common_name: String,
    /// DNS names or IP addresses.
    #[serde(default)]
    pub names: Vec<String>,
    /// Validity in days (default 90, at most 397).
    pub validity_days: Option<i64>,
    /// PKCS#10 request (PEM); if absent, a key pair is generated and returned once.
    pub csr: Option<String>,
    /// Algorithm of a generated key (default `ecdsa_p256`).
    #[schema(value_type = Option<String>)]
    pub key_algorithm: Option<KeyAlgorithm>,
    /// If set, also return the generated key and chain as PKCS#12 with this password.
    pub pkcs12_password: Option<String>,
}

/// An issued certificate; the private key is included only if it was generated here, exactly once.
#[derive(Serialize, ToSchema)]
pub struct IssuedCertificate {
    /// Metadata.
    pub certificate: CertificateInfo,
    /// Leaf certificate (PEM).
    pub certificate_pem: String,
    /// Leaf and intermediate (PEM bundle, configure this on the server).
    pub chain_pem: String,
    /// Root certificate (PEM, the trust anchor).
    pub root_pem: String,
    /// Generated private key (PKCS#8 PEM).
    pub private_key_pem: Option<String>,
    /// PKCS#12 (base64) with key and chain.
    pub pkcs12_base64: Option<String>,
}

fn subject(der: &[u8]) -> (String, OffsetDateTime) {
    x509_parser::parse_x509_certificate(der).map_or_else(
        |_| (String::new(), OffsetDateTime::UNIX_EPOCH),
        |(_, c)| {
            (
                c.subject().to_string(),
                c.validity().not_after.to_datetime(),
            )
        },
    )
}

fn info(c: &StoredCert) -> CertificateInfo {
    CertificateInfo {
        serial: c.serial.clone(),
        profile: c.profile.clone(),
        common_name: c.common_name.clone(),
        names: c.names.clone(),
        not_after: c.not_after,
        created_at: c.created_at,
        revoked_at: c.revoked_at,
    }
}

/// Loads a CA with its key and parents.
pub(crate) async fn authority(state: &AppState, id: &str) -> ApiResult<Authority> {
    crate::ca::load(state.pki.as_ref(), state.vault.as_deref(), id)
        .await
        .map_err(|e| match e {
            crate::ca::CaError::Internal(message) => {
                tracing::error!(error = %message, "cannot load CA");
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "internal error",
                )
            }
            other => ApiError::unavailable(other.to_string()),
        })
}

/// CRL distribution point and OCSP responder written into certificates of a CA.
pub(crate) fn revocation(state: &AppState, ca: &str) -> Revocation {
    revocation_urls(state.pki_public_url.as_deref(), ca)
}

pub(crate) fn revocation_urls(public_url: Option<&str>, ca: &str) -> Revocation {
    Revocation {
        crl_url: public_url.map(|base| format!("{base}/api/v1/pki/crl/{ca}")),
        ocsp_url: public_url.map(|base| format!("{base}/api/v1/pki/ocsp/{ca}")),
    }
}

/// Status and CA certificates.
#[utoipa::path(get, path = "/api/v1/pki", tag = "pki", responses((status = 200, body = PkiInfo)))]
pub async fn status(State(state): State<AppStateRef>, _authed: Authed) -> ApiResult<Json<PkiInfo>> {
    let authorities = state
        .pki
        .authorities()
        .await?
        .iter()
        .map(|ca| {
            let (subject, not_after) = subject(&ca.cert_der);
            AuthorityInfo {
                id: ca.id.clone(),
                parent_id: ca.parent_id.clone(),
                subject,
                not_after,
                key_online: ca.sealed_key.is_some(),
                offline_crl_next_update: ca.offline_crl.as_deref().and_then(crl_next_update),
                pem: export::pem(&CertificateDer::from(ca.cert_der.clone())),
            }
        })
        .collect();
    Ok(Json(PkiInfo {
        configured: state.vault.is_some(),
        authorities,
        acme: state.acme_enabled,
    }))
}

/// Creates root, infrastructure and tenant CAs (once, platform administrators).
#[utoipa::path(post, path = "/api/v1/pki/setup", tag = "pki", responses((status = 201, body = PkiInfo)))]
pub async fn setup(State(state): State<AppStateRef>, authed: Authed) -> ApiResult<Response> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    create_authorities(&state, Some(authed.actor.user.id)).await?;
    let response = status(State(state), authed).await?;
    Ok((StatusCode::CREATED, response).into_response())
}

/// Creates root, infrastructure and tenant CA (console setup or `pki.auto_setup`).
pub(crate) async fn create_authorities(state: &AppState, actor: Option<Uuid>) -> ApiResult<()> {
    let vault = state.vault.as_ref().ok_or_else(|| {
        ApiError::unavailable("the PKI is not configured ([pki] in control.toml)")
    })?;
    let root = Authority::new_root("opngw root CA", KeyAlgorithm::EcdsaP384, 3650)?;
    let infra = root.new_intermediate("opngw infrastructure CA", KeyAlgorithm::EcdsaP256, 1095)?;
    let tenant = root.new_intermediate("opngw tenant mTLS CA", KeyAlgorithm::EcdsaP256, 1095)?;
    let sealed = |id: &str, ca: &Authority| vault.seal(&format!("ca:{id}"), &ca.key_pkcs8());
    let cas = vec![
        StoredCa {
            id: ROOT_CA.into(),
            parent_id: None,
            cert_der: root.cert.to_vec(),
            sealed_key: Some(sealed(ROOT_CA, &root)?),
            crl_number: 0,
            offline_crl: None,
        },
        StoredCa {
            id: INFRA_CA.into(),
            parent_id: Some(ROOT_CA.into()),
            cert_der: infra.cert.to_vec(),
            sealed_key: Some(sealed(INFRA_CA, &infra)?),
            crl_number: 0,
            offline_crl: None,
        },
        StoredCa {
            id: TENANT_CA.into(),
            parent_id: Some(ROOT_CA.into()),
            cert_der: tenant.cert.to_vec(),
            sealed_key: Some(sealed(TENANT_CA, &tenant)?),
            crl_number: 0,
            offline_crl: None,
        },
    ];
    let entry = AuditEntry::new(actor, "pki.setup", "pki");
    state.pki.create_authorities(&cas, entry).await?;
    Ok(())
}

/// Exports the root key as password-protected PKCS#12 and removes it from the control plane.
///
/// The root only signs intermediates and its own CRL, so day-to-day issuance is unaffected. A root
/// CRL valid for one year is signed first and served while the key is offline.
#[utoipa::path(post, path = "/api/v1/pki/ca/root/offline", tag = "pki", request_body = OfflineRequest,
    responses((status = 200, body = OfflineRoot)))]
pub async fn root_offline(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<OfflineRequest>,
) -> ApiResult<Json<OfflineRoot>> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    if input.password.chars().count() < MIN_ROOT_PASSWORD {
        return Err(ApiError::bad_request(
            "the password must have at least 12 characters",
        ));
    }
    let root = authority(&state, ROOT_CA).await?;
    let revoked = state.pki.revoked(ROOT_CA).await?;
    let number = u64::try_from(state.pki.next_crl_number(ROOT_CA).await?).unwrap_or_default();
    let crl = root.crl(number, &revoked, OFFLINE_CRL_HOURS)?;
    let pkcs12 = export::pkcs12(&root.cert, &[], &root.key_pkcs8(), &input.password)?;
    let crl_next_update =
        crl_next_update(&crl).ok_or_else(|| ApiError::bad_request("invalid CRL"))?;
    let entry = AuditEntry::new(Some(authed.actor.user.id), "pki.root_offline", "ca:root")
        .after(serde_json::json!({ "crl_next_update": clock::format(crl_next_update) }));
    state.pki.take_ca_offline(ROOT_CA, &crl, entry).await?;
    Ok(Json(OfflineRoot {
        pkcs12_base64: STANDARD.encode(pkcs12),
        crl_next_update,
    }))
}

/// Imports the root key from its offline export (to renew the root CRL or sign intermediates).
#[utoipa::path(post, path = "/api/v1/pki/ca/root/online", tag = "pki", request_body = OnlineRequest,
    responses((status = 204)))]
pub async fn root_online(
    State(state): State<AppStateRef>,
    authed: Authed,
    Json(input): Json<OnlineRequest>,
) -> ApiResult<StatusCode> {
    authed.require(Permission::PlatformManage, Scope::Platform)?;
    let vault = state.vault.as_ref().ok_or_else(|| {
        ApiError::unavailable("the PKI is not configured ([pki] in control.toml)")
    })?;
    let stored = state
        .pki
        .authorities()
        .await?
        .into_iter()
        .find(|c| c.id == ROOT_CA)
        .ok_or_else(ApiError::not_found)?;
    let data = STANDARD
        .decode(input.pkcs12_base64.trim())
        .map_err(|_| ApiError::bad_request("the PKCS#12 file is not valid base64"))?;
    let (cert, key) = export::pkcs12_open(&data, &input.password)
        .map_err(|_| ApiError::bad_request("cannot open the PKCS#12 file (wrong password?)"))?;
    if cert != stored.cert_der {
        return Err(ApiError::bad_request(
            "the file holds a different root certificate",
        ));
    }
    let root = Authority::from_parts(CertificateDer::from(cert), vec![], &key)?;
    if !root.key_matches() {
        return Err(ApiError::bad_request(
            "the key does not belong to the root certificate",
        ));
    }
    let sealed = vault.seal(&format!("ca:{ROOT_CA}"), &root.key_pkcs8())?;
    let entry = AuditEntry::new(Some(authed.actor.user.id), "pki.root_online", "ca:root");
    state
        .pki
        .bring_ca_online(ROOT_CA, &sealed, entry)
        .await
        .map_err(|_| ApiError::bad_request("the root key is already online"))?;
    Ok(StatusCode::NO_CONTENT)
}

/// CA certificate as PEM (public, for trust stores).
#[utoipa::path(get, path = "/api/v1/pki/ca/{id}", tag = "pki", params(("id" = String, Path)),
    responses((status = 200, content_type = "application/x-pem-file", body = String)))]
pub async fn ca_pem(
    State(state): State<AppStateRef>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let ca = state
        .pki
        .authorities()
        .await?
        .into_iter()
        .find(|c| c.id == id)
        .ok_or_else(ApiError::not_found)?;
    let mut response = export::pem(&CertificateDer::from(ca.cert_der)).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-pem-file"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    Ok(response)
}

/// Current CRL of a CA (DER, public).
#[utoipa::path(get, path = "/api/v1/pki/crl/{id}", tag = "pki", params(("id" = String, Path)),
    responses((status = 200, content_type = "application/pkix-crl", body = Vec<u8>)))]
pub async fn crl(State(state): State<AppStateRef>, Path(id): Path<String>) -> ApiResult<Response> {
    let stored = state
        .pki
        .authorities()
        .await?
        .into_iter()
        .find(|c| c.id == id)
        .ok_or_else(ApiError::not_found)?;
    let der = if let (None, Some(offline)) = (&stored.sealed_key, stored.offline_crl) {
        // Signed when the key went offline.
        offline
    } else {
        let ca = authority(&state, &id).await?;
        let revoked = state.pki.revoked(&id).await?;
        let number = u64::try_from(state.pki.next_crl_number(&id).await?).unwrap_or_default();
        ca.crl(number, &revoked, 24)?
    };
    let mut response = der.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/pkix-crl"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    Ok(response)
}

/// Validity of an OCSP answer (`nextUpdate`).
const OCSP_HOURS: i64 = 4;
/// Upper bound of an OCSP request; a request for [`ocsp::MAX_IDS`] certificates is far smaller.
const MAX_OCSP_REQUEST: usize = 8 * 1024;

/// OCSP responder of a CA (RFC 6960, POST binding; public).
///
/// Answers are signed by the CA itself. Only CAs whose key is online answer; for others (the
/// offline root) the response is `unauthorized` and the CRL applies.
#[utoipa::path(post, path = "/api/v1/pki/ocsp/{id}", tag = "pki", params(("id" = String, Path)),
    request_body(content = Vec<u8>, content_type = "application/ocsp-request"),
    responses((status = 200, content_type = "application/ocsp-response", body = Vec<u8>)))]
pub async fn ocsp_post(
    State(state): State<AppStateRef>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    ocsp_answer(&state, &id, &body, false).await
}

/// OCSP responder of a CA (RFC 6960 GET binding: base64 request in the path; cacheable).
#[utoipa::path(get, path = "/api/v1/pki/ocsp/{id}/{request}", tag = "pki",
    params(("id" = String, Path), ("request" = String, Path, description = "base64 DER OCSP request")),
    responses((status = 200, content_type = "application/ocsp-response", body = Vec<u8>)))]
pub async fn ocsp_get(
    State(state): State<AppStateRef>,
    Path((id, request)): Path<(String, String)>,
) -> Response {
    match STANDARD.decode(request.trim()) {
        Ok(der) => ocsp_answer(&state, &id, &der, true).await,
        Err(_) => ocsp_reply(ocsp::error_response(ErrorStatus::MalformedRequest), false),
    }
}

async fn ocsp_answer(state: &AppState, id: &str, der: &[u8], cacheable: bool) -> Response {
    match ocsp_body(state, id, der).await {
        Ok(body) => ocsp_reply(body, cacheable),
        Err(status) => ocsp_reply(ocsp::error_response(status), false),
    }
}

async fn ocsp_body(state: &AppState, id: &str, der: &[u8]) -> Result<Vec<u8>, ErrorStatus> {
    if der.len() > MAX_OCSP_REQUEST {
        return Err(ErrorStatus::MalformedRequest);
    }
    let request = ocsp::parse_request(der).map_err(|_| ErrorStatus::MalformedRequest)?;
    let ca = authority(state, id)
        .await
        .map_err(|_| ErrorStatus::Unauthorized)?;
    let mut answers = Vec::with_capacity(request.ids.len());
    for cert_id in &request.ids {
        let stored = if ca.issued(cert_id) {
            state
                .pki
                .certificate(&cert_id.serial)
                .await
                .map_err(|_| ErrorStatus::InternalError)?
                .filter(|c| c.ca_id == id)
        } else {
            None
        };
        answers.push(match stored {
            Some(c) => c.revoked_at.map_or(CertStatus::Good, CertStatus::Revoked),
            None => CertStatus::Unknown,
        });
    }
    ca.ocsp_response(&request, &answers, OCSP_HOURS)
        .map_err(|_| ErrorStatus::InternalError)
}

fn ocsp_reply(body: Vec<u8>, cacheable: bool) -> Response {
    let mut response = body.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/ocsp-response"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if cacheable {
            "public, max-age=300"
        } else {
            "no-store"
        }),
    );
    response
}

async fn tenant_scope(state: &AppState, authed: &Authed, tenant: Uuid) -> ApiResult<(Uuid, Scope)> {
    let t = state
        .store
        .tenant(tenant)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let scope = Scope::Tenant {
        org: t.organization_id,
        tenant,
    };
    if !authed.actor.can(Permission::ConfigRead, scope) {
        return Err(ApiError::not_found());
    }
    Ok((t.organization_id, scope))
}

/// Certificates of a tenant.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/certificates", tag = "pki",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = Vec<CertificateInfo>)))]
pub async fn certificates(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<CertificateInfo>>> {
    tenant_scope(&state, &authed, tenant).await?;
    Ok(Json(
        state
            .pki
            .tenant_certificates(tenant)
            .await?
            .iter()
            .map(info)
            .collect(),
    ))
}

/// Issues a certificate from the tenant mTLS CA (for targets or API consumers).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/certificates", tag = "pki", request_body = CertificateRequest,
    params(("tenant" = Uuid, Path)), responses((status = 201, body = IssuedCertificate)))]
pub async fn issue(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<CertificateRequest>,
) -> ApiResult<Response> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    if input.profile == Profile::Node {
        return Err(ApiError::bad_request(
            "node certificates are issued to nodes only",
        ));
    }
    // URI names identify nodes and application environments; opngw issues those itself.
    if input
        .names
        .iter()
        .any(|n| n.trim().starts_with("spiffe://"))
    {
        return Err(ApiError::bad_request(
            "URI names are issued to nodes and environments only",
        ));
    }
    // DNS names of the certificate (IP addresses and e-mail addresses are no hosts).
    let dns_names = input
        .names
        .iter()
        .map(|n| n.trim())
        .filter(|n| !n.contains(['@', ':']) && n.parse::<std::net::IpAddr>().is_err());
    super::reserved::check_tenant(&state, tenant, dns_names).await?;
    let ca = authority(&state, TENANT_CA).await?;
    let request = LeafRequest {
        profile: input.profile,
        common_name: input.common_name.trim().to_owned(),
        subject_alt_names: input.names.clone(),
        validity_days: input.validity_days.unwrap_or(90),
        key: input.csr.clone().map_or_else(
            || KeySource::Generate(input.key_algorithm.unwrap_or_default()),
            KeySource::Csr,
        ),
    };
    let issued = ca.issue(&request, &revocation(&state, TENANT_CA))?;
    let pkcs12 = match (&issued.key, &input.pkcs12_password) {
        (Some(key), Some(password)) => {
            Some(STANDARD.encode(export::pkcs12(&issued.cert, &issued.chain, key, password)?))
        }
        _ => None,
    };
    let stored = StoredCert {
        serial: issued.serial.clone(),
        ca_id: TENANT_CA.into(),
        tenant_id: Some(tenant),
        profile: serde_json::to_value(input.profile)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default(),
        common_name: request.common_name.clone(),
        names: input.names,
        cert_der: issued.cert.to_vec(),
        not_after: issued.not_after,
        created_at: clock::now(),
        created_by: Some(authed.actor.user.id),
        revoked_at: None,
    };
    let entry = AuditEntry::new(Some(authed.actor.user.id), "certificate.issue", format!("certificate:{}", issued.serial))
        .org(org)
        .tenant(tenant)
        .after(serde_json::json!({ "profile": stored.profile, "common_name": stored.common_name, "names": stored.names, "csr": input.csr.is_some() }));
    state.pki.add_certificate(&stored, Some(entry)).await?;
    if stored.profile == "client" {
        super::config::republish(&state, None).await?;
    }
    let root = issued
        .chain
        .last()
        .cloned()
        .unwrap_or_else(|| issued.cert.clone());
    let body = IssuedCertificate {
        certificate: info(&stored),
        certificate_pem: export::pem(&issued.cert),
        chain_pem: export::bundle(&issued.cert, &issued.chain),
        root_pem: export::pem(&root),
        private_key_pem: issued.key.as_deref().map(export::key_pem),
        pkcs12_base64: pkcs12,
    };
    Ok((StatusCode::CREATED, Json(body)).into_response())
}

/// Revokes a certificate; it appears in the next CRL.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/certificates/{serial}/revoke", tag = "pki",
    params(("tenant" = Uuid, Path), ("serial" = String, Path)), responses((status = 204)))]
pub async fn revoke(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, serial)): Path<(Uuid, String)>,
) -> ApiResult<StatusCode> {
    let (org, scope) = tenant_scope(&state, &authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    let entry = AuditEntry::new(
        Some(authed.actor.user.id),
        "certificate.revoke",
        format!("certificate:{serial}"),
    )
    .org(org)
    .tenant(tenant);
    state.pki.revoke_certificate(tenant, &serial, entry).await?;
    super::config::republish(&state, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Certificate with intermediate as PEM bundle (no private key).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/certificates/{serial}/pem", tag = "pki",
    params(("tenant" = Uuid, Path), ("serial" = String, Path)), responses((status = 200, body = String)))]
pub async fn certificate_pem(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, serial)): Path<(Uuid, String)>,
) -> ApiResult<Response> {
    tenant_scope(&state, &authed, tenant).await?;
    let cert = state
        .pki
        .certificate(&serial)
        .await?
        .filter(|c| c.tenant_id == Some(tenant))
        .ok_or_else(ApiError::not_found)?;
    let issuer = state
        .pki
        .authorities()
        .await?
        .into_iter()
        .find(|c| c.id == cert.ca_id)
        .ok_or_else(ApiError::not_found)?;
    // Leaf followed by the issuing intermediate; the root is the client's trust anchor.
    let bundle = format!(
        "{}{}",
        export::pem(&CertificateDer::from(cert.cert_der)),
        export::pem(&CertificateDer::from(issuer.cert_der))
    );
    let mut response = bundle.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-pem-file"),
    );
    Ok(response)
}
