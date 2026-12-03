//! Custom firewall rules and named lists of a tenant (PLAN §5.8, ADR-0019). Both belong to the
//! draft and go live with the next deployment.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use opngw_core::firewall::{ListConfig, RuleAction, RuleConfig};
use opngw_waf::expr::{Expression, Lists};
use serde::Deserialize;
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, deploy_draft, tenant_scope};
use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::clock;
use crate::domain::Permission;
use crate::gateway::{EventFilter, Rule, RuleList, SecurityEvent, WafSettings, expression_lists};

/// New or changed rule.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleInput {
    /// Shown in security events.
    #[serde(default)]
    pub description: String,
    /// Condition (ADR-0019).
    pub expression: String,
    /// What happens on a match.
    #[schema(value_type = Object)]
    pub action: RuleAction,
    /// Order (lower first); new rules go last when omitted.
    #[serde(default)]
    pub position: Option<i64>,
    /// Disabled rules are not deployed.
    #[serde(default = "enabled")]
    pub enabled: bool,
}

const fn enabled() -> bool {
    true
}

/// New or changed list.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ListInput {
    /// Name (`a-z`, `0-9`, `_`).
    pub name: String,
    /// Items, e.g. IP addresses and networks.
    pub items: Vec<String>,
}

/// Compiles an expression against the tenant's lists; the error names the position.
fn check(expression: &str, lists: &Lists) -> ApiResult<()> {
    Expression::compile(expression, lists)
        .map(|_| ())
        .map_err(|e| ApiError::bad_request(format!("expression {e}")))
}

pub(super) fn rule_from_input(
    id: Uuid,
    tenant: Uuid,
    position: i64,
    input: RuleInput,
    lists: &Lists,
) -> ApiResult<Rule> {
    let rule = Rule {
        id,
        tenant_id: tenant,
        position: input.position.unwrap_or(position),
        description: input.description.trim().to_owned(),
        expression: input.expression.trim().to_owned(),
        action: input.action,
        enabled: input.enabled,
        updated_at: clock::now(),
    };
    let config = RuleConfig {
        id: id.to_string(),
        tenant: None,
        description: rule.description.clone(),
        expression: rule.expression.clone(),
        action: rule.action.clone(),
    };
    opngw_core::firewall::validate(&[config], &[])
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    check(&rule.expression, lists)?;
    crate::gateway::check_rule_keys(&rule.action).map_err(ApiError::bad_request)?;
    Ok(rule)
}

/// Every rule must still compile with the changed lists.
fn check_rules(rules: &[Rule], lists: &[RuleList]) -> ApiResult<()> {
    let lists = expression_lists(lists);
    for rule in rules {
        Expression::compile(&rule.expression, &lists).map_err(|e| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "rule_conflict",
                format!("rule {:?} would no longer compile: {e}", rule.description),
            )
        })?;
    }
    Ok(())
}

async fn writable(state: &AppState, authed: &Authed, tenant: Uuid) -> ApiResult<Uuid> {
    let (org, scope) = tenant_scope(state, authed, tenant).await?;
    authed.require(Permission::ConfigWrite, scope)?;
    Ok(org)
}

/// Firewall changes have no draft of their own: every change goes live at once (ADR-0082).
async fn go_live(state: &AppState, authed: &Authed, org: Uuid, tenant: Uuid) -> ApiResult<()> {
    deploy_draft(state, authed, org, tenant, "firewall.apply")
        .await
        .map(|_| ())
}

/// Firewall rules of a tenant (draft), in order.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/firewall/rules", tag = "firewall",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = Vec<Rule>)))]
pub async fn rules(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<Rule>>> {
    tenant_scope(&state, &authed, tenant).await?;
    Ok(Json(state.config.rules(tenant).await?))
}

/// Adds a rule to the draft (checked against the field schema and the tenant's lists).
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/firewall/rules", tag = "firewall", request_body = RuleInput,
    params(("tenant" = Uuid, Path)), responses((status = 201, body = Rule), (status = 400, body = super::ErrorBody)))]
pub async fn create_rule(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<RuleInput>,
) -> ApiResult<Response> {
    let org = writable(&state, &authed, tenant).await?;
    let existing = state.config.rules(tenant).await?;
    if existing.len() >= opngw_core::firewall::MAX_RULES {
        return Err(ApiError::bad_request("too many rules"));
    }
    let next = existing
        .iter()
        .map(|r| r.position)
        .max()
        .map_or(10, |p| p + 10);
    let lists = expression_lists(&state.config.rule_lists(tenant).await?);
    let rule = rule_from_input(Uuid::now_v7(), tenant, next, input, &lists)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "firewall_rule.create",
        format!("firewall_rule:{}", rule.id),
    )
    .after(&rule);
    state.config.save_rule(&rule, true, entry).await?;
    go_live(&state, &authed, org, tenant).await?;
    Ok((StatusCode::CREATED, Json(rule)).into_response())
}

/// Replaces a rule.
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/firewall/rules/{id}", tag = "firewall", request_body = RuleInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 200, body = Rule)))]
pub async fn update_rule(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<RuleInput>,
) -> ApiResult<Json<Rule>> {
    let org = writable(&state, &authed, tenant).await?;
    let current = state
        .config
        .rules(tenant)
        .await?
        .into_iter()
        .find(|r| r.id == id)
        .ok_or_else(ApiError::not_found)?;
    let lists = expression_lists(&state.config.rule_lists(tenant).await?);
    let rule = rule_from_input(id, tenant, current.position, input, &lists)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "firewall_rule.update",
        format!("firewall_rule:{id}"),
    )
    .before(&current)
    .after(&rule);
    state.config.save_rule(&rule, false, entry).await?;
    go_live(&state, &authed, org, tenant).await?;
    Ok(Json(rule))
}

/// Deletes a rule from the draft.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/firewall/rules/{id}", tag = "firewall",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 204)))]
pub async fn delete_rule(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let org = writable(&state, &authed, tenant).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "firewall_rule.delete",
        format!("firewall_rule:{id}"),
    );
    state.config.delete_rule(tenant, id, entry).await?;
    go_live(&state, &authed, org, tenant).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Named lists of a tenant (draft).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/firewall/lists", tag = "firewall",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = Vec<RuleList>)))]
pub async fn lists(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<Vec<RuleList>>> {
    tenant_scope(&state, &authed, tenant).await?;
    Ok(Json(state.config.rule_lists(tenant).await?))
}

pub(super) fn list_from_input(id: Uuid, tenant: Uuid, input: &ListInput) -> ApiResult<RuleList> {
    let list = RuleList {
        id,
        tenant_id: tenant,
        name: input.name.trim().to_owned(),
        items: input
            .items
            .iter()
            .map(|i| i.trim().to_owned())
            .filter(|i| !i.is_empty())
            .collect(),
        updated_at: clock::now(),
    };
    let config = ListConfig {
        name: list.name.clone(),
        tenant: None,
        items: list.items.clone(),
    };
    opngw_core::firewall::validate(&[], &[config])
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(list)
}

/// Adds a list to the draft.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/firewall/lists", tag = "firewall", request_body = ListInput,
    params(("tenant" = Uuid, Path)), responses((status = 201, body = RuleList)))]
pub async fn create_list(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<ListInput>,
) -> ApiResult<Response> {
    let org = writable(&state, &authed, tenant).await?;
    if state.config.rule_lists(tenant).await?.len() >= opngw_core::firewall::MAX_LISTS {
        return Err(ApiError::bad_request("too many lists"));
    }
    let list = list_from_input(Uuid::now_v7(), tenant, &input)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "rule_list.create",
        format!("rule_list:{}", list.id),
    )
    .after(serde_json::json!({ "name": list.name, "items": list.items.len() }));
    state.config.save_rule_list(&list, true, entry).await?;
    go_live(&state, &authed, org, tenant).await?;
    Ok((StatusCode::CREATED, Json(list)).into_response())
}

/// Replaces a list; rejected if a rule would no longer compile (e.g. after renaming).
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/firewall/lists/{id}", tag = "firewall", request_body = ListInput,
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 200, body = RuleList)))]
pub async fn update_list(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
    Json(input): Json<ListInput>,
) -> ApiResult<Json<RuleList>> {
    let org = writable(&state, &authed, tenant).await?;
    let list = list_from_input(id, tenant, &input)?;
    let mut lists = state.config.rule_lists(tenant).await?;
    let slot = lists
        .iter_mut()
        .find(|l| l.id == id)
        .ok_or_else(ApiError::not_found)?;
    *slot = list.clone();
    check_rules(&state.config.rules(tenant).await?, &lists)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "rule_list.update",
        format!("rule_list:{id}"),
    )
    .after(serde_json::json!({ "name": list.name, "items": list.items.len() }));
    state.config.save_rule_list(&list, false, entry).await?;
    go_live(&state, &authed, org, tenant).await?;
    Ok(Json(list))
}

/// Deletes a list; rejected while a rule uses it.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/firewall/lists/{id}", tag = "firewall",
    params(("tenant" = Uuid, Path), ("id" = Uuid, Path)), responses((status = 204), (status = 422, body = super::ErrorBody)))]
pub async fn delete_list(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let org = writable(&state, &authed, tenant).await?;
    let mut lists = state.config.rule_lists(tenant).await?;
    lists.retain(|l| l.id != id);
    check_rules(&state.config.rules(tenant).await?, &lists)?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "rule_list.delete",
        format!("rule_list:{id}"),
    );
    state.config.delete_rule_list(tenant, id, entry).await?;
    go_live(&state, &authed, org, tenant).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// New managed ruleset settings.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WafInput {
    /// `off`, `monitor` or `block`.
    #[schema(value_type = String)]
    pub mode: opngw_core::firewall::WafMode,
    /// Disabled categories.
    #[serde(default)]
    pub disabled: Vec<String>,
    /// Ignored findings.
    #[serde(default)]
    #[schema(value_type = Vec<Object>)]
    pub exceptions: Vec<opngw_core::firewall::WafException>,
    /// Spam heuristics: `{"enabled": true, "honeypots": ["website"], "duplicates": 3, "bursts": 10}`.
    #[serde(default)]
    #[schema(value_type = Object)]
    pub spam: opngw_core::firewall::SpamConfig,
    /// Response inspection: `{"mode": "mask", "disabled": [], "max_body_bytes": 262144, "mask": "[REDACTED]"}`.
    #[serde(default)]
    #[schema(value_type = Object)]
    pub response: opngw_core::firewall::ResponseInspectionConfig,
    /// Leaked-credential checks: `{"mode": "flag", "paths": ["/login"], "fields": ["password"]}`.
    #[serde(default)]
    #[schema(value_type = Object)]
    pub leaked_credentials: opngw_core::firewall::LeakedCredentialsConfig,
    /// Multi-step abuse sequence detection rules.
    #[serde(default)]
    #[schema(value_type = Vec<Object>)]
    pub sequences: Vec<opngw_core::firewall::SequenceRuleConfig>,
    /// Client-side script monitoring: `{"mode": "report_only", "allowed_sources": ["self"]}`.
    #[serde(default)]
    #[schema(value_type = Object)]
    pub script_monitoring: opngw_core::firewall::ScriptMonitoringConfig,
    /// Adaptive L7 `DDoS` protection: `{"mode": "mitigate", "sensitivity": 3, "trigger_requests": 50, "client_burst_limit": 20, "action": "challenge"}`.
    #[serde(default)]
    #[schema(value_type = Object)]
    pub ddos: opngw_core::firewall::DdosConfig,
}

/// Managed ruleset settings (draft); without settings the tenant runs in monitor mode.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/firewall/waf", tag = "firewall",
    params(("tenant" = Uuid, Path)), responses((status = 200, body = WafSettings)))]
pub async fn waf(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Json<WafSettings>> {
    tenant_scope(&state, &authed, tenant).await?;
    Ok(Json(state.config.waf_settings(tenant).await?.unwrap_or(
        WafSettings {
            tenant_id: tenant,
            mode: opngw_core::firewall::WafMode::Monitor,
            disabled: Vec::new(),
            exceptions: Vec::new(),
            spam: opngw_core::firewall::SpamConfig::default(),
            response: opngw_core::firewall::ResponseInspectionConfig::default(),
            leaked_credentials: opngw_core::firewall::LeakedCredentialsConfig::default(),
            sequences: Vec::new(),
            script_monitoring: opngw_core::firewall::ScriptMonitoringConfig::default(),
            ddos: opngw_core::firewall::DdosConfig::default(),
            updated_at: clock::now(),
        },
    )))
}

/// Replaces the managed ruleset settings (draft).
#[utoipa::path(put, path = "/api/v1/tenants/{tenant}/firewall/waf", tag = "firewall", request_body = WafInput,
    params(("tenant" = Uuid, Path)), responses((status = 200, body = WafSettings)))]
pub async fn set_waf(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Json(input): Json<WafInput>,
) -> ApiResult<Json<WafSettings>> {
    let org = writable(&state, &authed, tenant).await?;
    let settings = WafSettings {
        tenant_id: tenant,
        mode: input.mode,
        disabled: input.disabled,
        exceptions: input.exceptions,
        spam: input.spam,
        response: input.response,
        leaked_credentials: input.leaked_credentials,
        sequences: input.sequences,
        script_monitoring: input.script_monitoring,
        ddos: input.ddos,
        updated_at: clock::now(),
    };
    let config = opngw_core::firewall::WafConfig {
        tenant: None,
        mode: settings.mode,
        disabled: settings.disabled.clone(),
        exceptions: settings.exceptions.clone(),
        spam: settings.spam.clone(),
        response: settings.response.clone(),
        leaked_credentials: settings.leaked_credentials.clone(),
        sequences: settings.sequences.clone(),
        script_monitoring: settings.script_monitoring.clone(),
        ddos: settings.ddos.clone(),
    };
    opngw_core::firewall::validate_waf(&config)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "waf.update",
        format!("tenant:{tenant}"),
    )
    .after(&settings);
    state
        .config
        .save_waf_settings(tenant, &settings, entry)
        .await?;
    go_live(&state, &authed, org, tenant).await?;
    Ok(Json(settings))
}

/// Filter of the security event list.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct EventQuery {
    /// Only events with an id below (next page).
    pub before: Option<i64>,
    /// `block`, `log`, `skip` or `set_header`.
    pub action: Option<String>,
    /// Rule id prefix, e.g. `managed:sqli`.
    pub rule: Option<String>,
    /// At most this many (default 100, at most 500).
    pub limit: Option<i64>,
    /// Only events before this time (Unix milliseconds; paging across a data region's gateways).
    pub before_at: Option<i64>,
}

/// Security events of a tenant, newest first (kept as the tenant's retention says, ADR-0038). For
/// a tenant pinned to a data region they come from its gateways (ADR-0042).
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/security-events", tag = "firewall",
    params(("tenant" = Uuid, Path), EventQuery), responses((status = 200, body = Vec<SecurityEvent>)))]
pub async fn security_events(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path(tenant): Path<Uuid>,
    Query(query): Query<EventQuery>,
) -> ApiResult<(axum::http::HeaderMap, Json<Vec<SecurityEvent>>)> {
    use super::traffic::{from_ms, partial, region_of, regional};
    tenant_scope(&state, &authed, tenant).await?;
    let filter = EventFilter {
        before: query.before,
        before_at: query.before_at.map(from_ms),
        action: query.action.filter(|a| !a.is_empty()),
        rule: query.rule.filter(|r| !r.is_empty()),
        limit: query.limit.unwrap_or(100).clamp(1, 500),
    };
    let mut events = state.config.security_events(tenant, &filter).await?;
    let mut missing = 0;
    if let Some(region) = region_of(&state, tenant).await? {
        let query = opngw_core::regional::QueryFilter {
            before_ms: query.before_at,
            action: filter.action.clone(),
            rule: filter.rule.clone(),
            limit: usize::try_from(filter.limit).unwrap_or(100),
            ..opngw_core::regional::QueryFilter::default()
        };
        let (lines, absent) = regional::<opngw_core::regional::EventLine>(
            &state,
            &region,
            tenant,
            "security_events",
            &query,
        )
        .await;
        missing = absent;
        events.extend(
            lines
                .into_iter()
                .map(|l| SecurityEvent::from_line(tenant, l)),
        );
        events.sort_by_key(|e| std::cmp::Reverse(e.at));
        events.truncate(usize::try_from(filter.limit).unwrap_or(100));
    }
    Ok((partial(missing), Json(events)))
}
