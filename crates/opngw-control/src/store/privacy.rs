//! Data subject rights (GDPR Art. 15 and 17, ADR-0039): what is stored about an account, erasing an
//! account and erasing what the gateways recorded for one credential.

use crate::store::db::Db;
use uuid::Uuid;

use super::sqlite::{AuditRow, append_audit, export_record};
use super::{StoreError, StoreResult};
use crate::audit::AuditEntry;
use crate::clock;

/// Audit records about an account: those it made and those whose subject it is, oldest first.
pub(super) async fn audit_about_user(
    pool: &Db,
    user: Uuid,
) -> StoreResult<Vec<opngw_core::audit::ExportRecord>> {
    let rows: Vec<AuditRow> = sqlx::query_as(
        "SELECT seq, id, at, actor_user_id, organization_id, tenant_id, action, subject, before, \
         after, prev_hash, hash FROM audit_log WHERE actor_user_id = ? OR subject = ? ORDER BY seq",
    )
    .bind(user.to_string())
    .bind(format!("user:{user}"))
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(export_record).collect()
}

/// Erases an account: sign-in data, sessions, tokens, memberships and invitations to its address
/// (accepted ones too, they carry the address) are deleted; e-mail and name are replaced and the
/// account is disabled. The id stays, so audit records keep pointing to it (evidence,
/// Art. 17(3)). The super admin and the only owner of an organization cannot be erased.
pub(super) async fn erase_user(pool: &Db, user: Uuid, audit: AuditEntry) -> StoreResult<()> {
    let id = user.to_string();
    let mut tx = pool.begin_write().await?;
    let row: Option<(String, crate::store::db::Flag)> =
        sqlx::query_as("SELECT email, super_admin FROM users WHERE id = ? AND disabled_at IS NULL")
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await?;
    let (email, super_admin) = row.ok_or(StoreError::NotFound)?;
    let super_admin = super_admin.0;
    if super_admin {
        return Err(StoreError::Rejected(
            "the super admin cannot be erased; transfer the role first",
        ));
    }
    let sole_owner: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM org_memberships m WHERE m.user_id = ? AND m.role = 'owner' \
         AND NOT EXISTS (SELECT 1 FROM org_memberships o WHERE o.organization_id = m.organization_id \
         AND o.role = 'owner' AND o.user_id <> m.user_id)",
    )
    .bind(&id)
    .fetch_one(&mut *tx)
    .await?;
    if sole_owner > 0 {
        return Err(StoreError::Rejected(
            "the only owner of an organization cannot be erased; make someone else owner first",
        ));
    }
    for sql in [
        "DELETE FROM sessions WHERE user_id = ?",
        "DELETE FROM passkeys WHERE user_id = ?",
        "DELETE FROM recovery_codes WHERE user_id = ?",
        "DELETE FROM user_identities WHERE user_id = ?",
        "DELETE FROM sso_requests WHERE user_id = ?",
        "DELETE FROM scim_users WHERE user_id = ?",
        "DELETE FROM management_tokens WHERE user_id = ?",
        "DELETE FROM registry_logins WHERE user_id = ?",
        "DELETE FROM app_notifications WHERE app_login_id IN \
         (SELECT id FROM app_logins WHERE user_id = ?)",
        "DELETE FROM app_logins WHERE user_id = ?",
        "DELETE FROM app_pairings WHERE user_id = ?",
        "DELETE FROM mfa_challenges WHERE user_id = ?",
        "DELETE FROM tenant_memberships WHERE user_id = ?",
        "DELETE FROM org_memberships WHERE user_id = ?",
    ] {
        sqlx::query(sql).bind(&id).execute(&mut *tx).await?;
    }
    sqlx::query("DELETE FROM invitations WHERE email = ?")
        .bind(&email)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE users SET email = ?, display_name = 'Erased account', platform_admin = 0, \
         sso_idp_id = NULL, disabled_at = ? WHERE id = ?",
    )
    .bind(format!("erased+{id}@invalid"))
    .bind(clock::format(clock::now()))
    .bind(&id)
    .execute(&mut *tx)
    .await?;
    append_audit(&mut tx, audit).await?;
    tx.commit().await?;
    Ok(())
}

/// What erasing a credential removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
pub struct CredentialErasure {
    /// Traffic log records.
    pub traffic: u64,
    /// Usage counters per API version and day.
    pub usage: u64,
    /// Quota counters.
    pub quota: u64,
}

/// Erases what the gateways recorded for one API key or OAuth client of a tenant (traffic records,
/// usage per version, quota counters); the erasure itself is audited with its counts.
pub(super) async fn erase_credential(
    pool: &Db,
    tenant: Uuid,
    credential: &str,
    audit: AuditEntry,
) -> StoreResult<CredentialErasure> {
    let tenant = tenant.to_string();
    let mut tx = pool.begin_write().await?;
    let traffic = sqlx::query("DELETE FROM traffic_log WHERE tenant_id = ? AND credential = ?")
        .bind(&tenant)
        .bind(credential)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    let usage =
        sqlx::query("DELETE FROM version_usage WHERE tenant_id = ? AND (caller = ? OR caller = ?)")
            .bind(&tenant)
            .bind(format!("key:{credential}"))
            .bind(format!("client:{credential}"))
            .execute(&mut *tx)
            .await?
            .rows_affected();
    let quota = sqlx::query("DELETE FROM quota_usage WHERE tenant_id = ? AND key = ?")
        .bind(&tenant)
        .bind(format!("credential:{credential}"))
        .execute(&mut *tx)
        .await?
        .rows_affected();
    let erased = CredentialErasure {
        traffic,
        usage,
        quota,
    };
    append_audit(&mut tx, audit.after(erased)).await?;
    tx.commit().await?;
    Ok(erased)
}
