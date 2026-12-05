//! ACME client (RFC 8555) for public listener certificates.
//!
//! The control plane orders certificates, not the gateways: with several gateways behind one DNS
//! name, the CA's validation request may reach any of them, so every gateway must know every
//! challenge. Challenges (not secret) travel in the signed snapshot; issued chains too, private
//! keys only over the authenticated sync API (`ListenerKey`). TLS-ALPN-01 challenges travel the
//! same way; DNS-01 records are written with the tenant's DNS provider ([`crate::dns`]) and are the
//! only way to wildcard names (ADR-0018).

use std::sync::Arc;
use std::time::Duration;

use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use opngw_core::snapshot::{AcmeChallenge, AcmeTlsAlpnChallenge};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use time::OffsetDateTime;
use tokio::sync::watch;

use crate::api::AppState;
use crate::audit::AuditEntry;
use crate::clock;
use crate::config::AcmeConfig;
use crate::dns;
use crate::store::{Challenge, GatewayChallenge, PublicCert};

/// Wait after a failed order before trying again.
const RETRY_AFTER: time::Duration = time::Duration::minutes(15);
/// Regular check for due renewals.
const CHECK_INTERVAL: Duration = Duration::from_secs(300);
/// How long to wait for connected gateways to apply the snapshot with the challenges.
const PROPAGATION_TIMEOUT: Duration = Duration::from_secs(30);
/// Nodes seen within this window must have the challenges before the CA is told to validate.
const LIVE_WINDOW: time::Duration = time::Duration::seconds(90);

type AcmeResult<T> = Result<T, String>;

/// Whether a certificate needs an order now: never issued, or in the last third of its lifetime;
/// after a failure, only once [`RETRY_AFTER`] has passed.
#[must_use]
pub fn due(cert: &PublicCert, now: OffsetDateTime) -> bool {
    let backoff =
        cert.last_error.is_some() && cert.attempted_at.is_some_and(|at| now - at < RETRY_AFTER);
    if backoff {
        return false;
    }
    match (cert.not_before, cert.not_after) {
        (Some(from), Some(until)) => now >= until - (until - from) / 3,
        _ => true,
    }
}

/// Orders and renews public certificates until `stop` is set.
pub async fn run(state: Arc<AppState>, config: AcmeConfig, mut stop: watch::Receiver<bool>) {
    tracing::info!(directory = %config.directory, "ACME client started");
    ensure_platform_certs(&state).await;
    let client = dns::Client::default();
    loop {
        tick(&state, &config, &client).await;
        tokio::select! {
            () = state.acme_wake.notified() => {}
            () = tokio::time::sleep(CHECK_INTERVAL) => {}
            _ = stop.changed() => break,
        }
    }
}

/// Requests a platform certificate (no tenant, HTTP-01) for every platform host that has none.
async fn ensure_platform_certs(state: &AppState) {
    let certs = match state.acme.public_certs().await {
        Ok(certs) => certs,
        Err(err) => {
            tracing::error!(error = %err, "cannot load public certificates");
            return;
        }
    };
    for route in &state.login.upstream.platform_routes {
        if certs.iter().any(|c| c.hosts.contains(&route.host)) {
            continue;
        }
        let cert = PublicCert {
            id: uuid::Uuid::now_v7(),
            tenant_id: None,
            hosts: vec![route.host.clone()],
            status: "pending".into(),
            chain_pem: None,
            sealed_key: None,
            not_before: None,
            not_after: None,
            last_error: None,
            attempted_at: None,
            created_at: clock::now(),
            challenge: crate::store::Challenge::Http01,
            dns_provider_id: None,
        };
        let entry = AuditEntry::new(
            None,
            "public_certificate.request",
            format!("public_certificate:{}", cert.id),
        )
        .after(serde_json::json!({ "hosts": cert.hosts, "platform": true }));
        match state.acme.create_public_cert(&cert, entry).await {
            Ok(()) => tracing::info!(host = route.host, "platform certificate requested"),
            Err(err) => {
                tracing::warn!(host = route.host, error = %err, "cannot request a platform certificate");
            }
        }
    }
}

async fn tick(state: &AppState, config: &AcmeConfig, client: &dns::Client) {
    let certs = match state.acme.public_certs().await {
        Ok(certs) => certs,
        Err(err) => {
            tracing::error!(error = %err, "cannot load public certificates");
            return;
        }
    };
    let now = clock::now();
    for cert in certs.into_iter().filter(|c| due(c, now)) {
        if let Err(err) = state.acme.mark_attempt(cert.id).await {
            tracing::error!(error = %err, "cannot record ACME attempt");
            continue;
        }
        let result = order(state, config, client, &cert).await;
        // Challenges are only needed while an order runs.
        let cleared = state.acme.set_challenges(cert.id, &[]).await;
        if let Err(err) = &result {
            tracing::warn!(certificate = %cert.id, hosts = ?cert.hosts, error = %err, "ACME order failed");
            let _ = state.acme.store_failure(cert.id, err).await;
        }
        if cleared.is_err() || republish(state).await.is_err() {
            tracing::error!(certificate = %cert.id, "cannot publish configuration after ACME order");
        }
    }
}

async fn republish(state: &AppState) -> AcmeResult<u64> {
    crate::api::republish(state, None)
        .await
        .map_err(|e| format!("cannot publish the configuration: {}", e.message()))
}

async fn account(state: &AppState, config: &AcmeConfig) -> AcmeResult<Account> {
    let vault = state.vault.as_ref().ok_or("the PKI is not configured")?;
    let directory = config.directory.as_str();
    let context = format!("acme-account:{directory}");
    let builder = || match &config.ca_bundle {
        Some(path) => Account::builder_with_root(path),
        None => Account::builder(),
    };
    let err = |e: &dyn std::fmt::Display| e.to_string();
    if let Some(sealed) = state
        .acme
        .acme_account(directory)
        .await
        .map_err(|e| err(&e))?
    {
        let plain = vault.open(&context, &sealed).map_err(|e| err(&e))?;
        let credentials: AccountCredentials =
            serde_json::from_slice(&plain).map_err(|e| err(&e))?;
        return builder()
            .map_err(|e| err(&e))?
            .from_credentials(credentials)
            .await
            .map_err(|e| err(&e));
    }
    let contact: Vec<&str> = config.contact.iter().map(String::as_str).collect();
    let (account, credentials) = builder()
        .map_err(|e| err(&e))?
        .create(
            &NewAccount {
                contact: &contact,
                terms_of_service_agreed: config.accept_terms,
                only_return_existing: false,
            },
            directory.to_owned(),
            None,
        )
        .await
        .map_err(|e| err(&e))?;
    let plain = serde_json::to_vec(&credentials).map_err(|e| err(&e))?;
    let sealed = vault.seal(&context, &plain).map_err(|e| err(&e))?;
    state
        .acme
        .set_acme_account(directory, &sealed)
        .await
        .map_err(|e| err(&e))?;
    tracing::info!(account = %account.id(), "ACME account created");
    Ok(account)
}

async fn order(
    state: &AppState,
    config: &AcmeConfig,
    client: &dns::Client,
    cert: &PublicCert,
) -> AcmeResult<()> {
    let err = |e: &dyn std::fmt::Display| e.to_string();
    let account = account(state, config).await?;
    let provider = match cert.challenge {
        Challenge::Dns01 => Some(dns_provider(state, config, cert).await?),
        _ => None,
    };
    let identifiers: Vec<Identifier> = cert.hosts.iter().cloned().map(Identifier::Dns).collect();
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .map_err(|e| err(&e))?;
    let kind = match cert.challenge {
        Challenge::Http01 => ChallengeType::Http01,
        Challenge::TlsAlpn01 => ChallengeType::TlsAlpn01,
        Challenge::Dns01 => ChallengeType::Dns01,
    };

    // 1. Collect the challenges: gateway challenges go into the snapshot, DNS-01 records to the
    //    tenant's DNS provider.
    let mut gateway = Vec::new();
    let mut records = Vec::new();
    let mut authorizations = order.authorizations();
    let mut prepared = Ok(());
    while let Some(authz) = authorizations.next().await {
        let mut authz = authz.map_err(|e| err(&e))?;
        match authz.status {
            AuthorizationStatus::Pending => {}
            AuthorizationStatus::Valid => continue,
            status => return Err(format!("authorization is {status:?}")),
        }
        let Identifier::Dns(host) = authz.identifier().identifier.clone() else {
            return Err("unexpected identifier type".into());
        };
        let challenge = authz
            .challenge(kind.clone())
            .ok_or_else(|| format!("the CA offers no {} challenge", cert.challenge.as_str()))?;
        let key_authorization = challenge.key_authorization();
        match (cert.challenge, &provider) {
            (Challenge::Http01, _) => gateway.push(GatewayChallenge::Http01(AcmeChallenge {
                token: challenge.token.clone(),
                key_authorization: key_authorization.as_str().to_owned(),
            })),
            (Challenge::TlsAlpn01, _) => {
                gateway.push(GatewayChallenge::TlsAlpn01(AcmeTlsAlpnChallenge {
                    host,
                    key_authorization: key_authorization.as_str().to_owned(),
                }));
            }
            (Challenge::Dns01, Some((provider, _))) => {
                // A wildcard's authorization names the base domain: one record name for both.
                let fqdn = format!("_acme-challenge.{host}.");
                let value = key_authorization.dns_value();
                match provider.present(client, &fqdn, &value).await {
                    Ok(record) => records.push((fqdn, value, record)),
                    Err(e) => {
                        prepared = Err(format!("DNS provider: {e}"));
                        break;
                    }
                }
            }
            (Challenge::Dns01, None) => return Err("no DNS provider".into()),
        }
    }
    let result = match prepared {
        Ok(()) => {
            validate_and_finish(
                state,
                cert,
                &mut order,
                kind,
                &gateway,
                &records,
                provider.as_ref(),
            )
            .await
        }
        Err(e) => Err(e),
    };
    if let Some((provider, _)) = &provider {
        for (fqdn, value, record) in &records {
            if let Err(e) = provider.cleanup(client, fqdn, value, record).await {
                tracing::warn!(certificate = %cert.id, fqdn, error = %e, "cannot remove the DNS-01 record");
            }
        }
    }
    result
}

/// The tenant's DNS provider of a DNS-01 certificate, with its propagation wait.
async fn dns_provider(
    state: &AppState,
    config: &AcmeConfig,
    cert: &PublicCert,
) -> AcmeResult<(dns::Provider, Duration)> {
    let id = cert
        .dns_provider_id
        .ok_or("DNS-01 without a DNS provider")?;
    let record = state
        .acme
        .dns_provider(id)
        .await
        .map_err(|e| e.to_string())?
        .filter(|p| Some(p.tenant_id) == cert.tenant_id)
        .ok_or("the DNS provider no longer exists")?;
    let vault = state.vault.as_ref().ok_or("the PKI is not configured")?;
    let secret = vault
        .open(&format!("dns-provider:{id}"), &record.sealed_secret)
        .map_err(|e| e.to_string())?;
    let secret = String::from_utf8(secret).map_err(|e| e.to_string())?;
    let settings: dns::Settings =
        serde_json::from_value(record.settings).map_err(|e| e.to_string())?;
    let provider = dns::Provider::new(
        &record.kind,
        &settings,
        secret,
        &config.cloudflare_api,
        &state.dns_technitium,
    )?;
    Ok((provider, Duration::from_secs(settings.propagation_seconds)))
}

/// Publishes the gateway challenges or waits for DNS propagation, tells the CA to validate, then
/// finalizes and stores the certificate.
async fn validate_and_finish(
    state: &AppState,
    cert: &PublicCert,
    order: &mut instant_acme::Order,
    kind: ChallengeType,
    gateway: &[GatewayChallenge],
    records: &[(String, String, String)],
    provider: Option<&(dns::Provider, Duration)>,
) -> AcmeResult<()> {
    let err = |e: &dyn std::fmt::Display| e.to_string();
    if !gateway.is_empty() {
        state
            .acme
            .set_challenges(cert.id, gateway)
            .await
            .map_err(|e| err(&e))?;
        let version = republish(state).await?;
        await_nodes(state, version).await;
    }
    if let (false, Some((_, propagation))) = (records.is_empty(), provider) {
        tokio::time::sleep(*propagation).await;
    }

    // 2. Tell the CA to validate.
    let mut authorizations = order.authorizations();
    while let Some(authz) = authorizations.next().await {
        let mut authz = authz.map_err(|e| err(&e))?;
        if authz.status != AuthorizationStatus::Pending {
            continue;
        }
        if let Some(mut challenge) = authz.challenge(kind.clone()) {
            challenge.set_ready().await.map_err(|e| err(&e))?;
        }
    }

    // 3. Finalize with a fresh key (generated here, sealed at rest) and fetch the chain.
    let retries = RetryPolicy::new().timeout(Duration::from_secs(120));
    let status = order.poll_ready(&retries).await.map_err(|e| err(&e))?;
    if status != OrderStatus::Ready {
        return Err(format!("order is {status:?}"));
    }
    let key_pem = order.finalize().await.map_err(|e| err(&e))?;
    let chain_pem = order
        .poll_certificate(&retries)
        .await
        .map_err(|e| err(&e))?;
    let (not_before, not_after) = validity(&chain_pem)?;
    let vault = state.vault.as_ref().ok_or("the PKI is not configured")?;
    let sealed = vault
        .seal(&format!("listener:{}", cert.id), key_pem.as_bytes())
        .map_err(|e| err(&e))?;
    let mut entry = AuditEntry::new(
        None,
        "public_certificate.issue",
        format!("public_certificate:{}", cert.id),
    );
    if let Some(tenant) = cert.tenant_id {
        entry = entry.tenant(tenant);
    }
    let entry = entry
        .after(serde_json::json!({ "hosts": cert.hosts, "not_after": clock::format(not_after) }));
    state
        .acme
        .store_issued(cert.id, &chain_pem, &sealed, not_before, not_after, entry)
        .await
        .map_err(|e| err(&e))?;
    tracing::info!(certificate = %cert.id, hosts = ?cert.hosts, not_after = %clock::format(not_after), "ACME certificate issued");
    Ok(())
}

/// Waits until every recently seen gateway and edge reports `version` (or later), at most
/// [`PROPAGATION_TIMEOUT`]; the CA retries validation briefly anyway.
async fn await_nodes(state: &AppState, version: u64) {
    let deadline = tokio::time::Instant::now() + PROPAGATION_TIMEOUT;
    let target = i64::try_from(version).unwrap_or(i64::MAX);
    loop {
        let now = clock::now();
        let pending = state.config.nodes().await.map_or(1, |nodes| {
            nodes
                .iter()
                // Other roles report versions of their own state, not of the snapshot.
                .filter(|n| n.role.is_data_plane())
                .filter(|n| n.last_seen_at.is_some_and(|seen| now - seen < LIVE_WINDOW))
                .filter(|n| n.reported_version.is_none_or(|v| v < target))
                .count()
        });
        if pending == 0 {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            tracing::warn!(
                pending,
                version,
                "not all gateways applied the ACME challenges in time"
            );
            return;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Validity of the leaf (first certificate) of a PEM chain.
fn validity(chain_pem: &str) -> AcmeResult<(OffsetDateTime, OffsetDateTime)> {
    let leaf = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .next()
        .ok_or("the CA returned no certificate")?
        .map_err(|e| e.to_string())?;
    let (_, cert) = x509_parser::parse_x509_certificate(&leaf).map_err(|e| e.to_string())?;
    let validity = cert.validity();
    Ok((
        validity.not_before.to_datetime(),
        validity.not_after.to_datetime(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn cert(
        issued: Option<(i64, i64)>,
        error: bool,
        attempted_mins_ago: Option<i64>,
    ) -> PublicCert {
        let now = clock::now();
        PublicCert {
            id: Uuid::nil(),
            tenant_id: Some(Uuid::nil()),
            hosts: vec!["example.com".into()],
            status: "pending".into(),
            chain_pem: None,
            sealed_key: None,
            not_before: issued.map(|(from, _)| now + time::Duration::days(from)),
            not_after: issued.map(|(_, until)| now + time::Duration::days(until)),
            last_error: error.then(|| "boom".into()),
            attempted_at: attempted_mins_ago.map(|m| now - time::Duration::minutes(m)),
            created_at: now,
            challenge: Challenge::Http01,
            dns_provider_id: None,
        }
    }

    #[test]
    fn new_certificates_are_due() {
        assert!(due(&cert(None, false, None), clock::now()));
    }

    #[test]
    fn renewal_starts_in_the_last_third() {
        // 90-day certificate issued 10 days ago: not due; 61 days ago: due.
        assert!(!due(
            &cert(Some((-10, 80)), false, Some(14_400)),
            clock::now()
        ));
        assert!(due(
            &cert(Some((-61, 29)), false, Some(87_840)),
            clock::now()
        ));
    }

    #[test]
    fn failures_back_off() {
        assert!(!due(&cert(None, true, Some(5)), clock::now()));
        assert!(due(&cert(None, true, Some(16)), clock::now()));
    }
}
