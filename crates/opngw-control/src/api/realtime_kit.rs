//! Meetings like `RealtimeKit` (ADR-0156): meetings, presets and participants of a realtime app
//! under `/tenants/{t}/realtime/kit/{app}/…`, and the participants' join WebSocket
//! `/realtime/v1/kit/join`, which drives one SFU session per participant (ADR-0155).

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use utoipa::ToSchema;
use uuid::Uuid;

use super::config::{audit, tenant_scope};
use super::realms::PageQuery;
use super::{ApiError, ApiResult, AppState, AppStateRef, Authed};
use crate::clock;
use crate::domain::Permission;
use crate::kit::{Claims, Member, Permissions, Track};
use crate::store::{Meeting, Participant, Preset, RealtimeApp};

/// A meeting's fields.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, default)]
pub struct MeetingInput {
    pub title: Option<String>,
    /// `ACTIVE` or `INACTIVE`.
    pub status: Option<String>,
    pub record_on_start: Option<bool>,
    /// Accepted for `RealtimeKit` compatibility; meetings run on the app's media node.
    pub preferred_region: Option<String>,
}

/// A page of meetings.
#[derive(Debug, Serialize, ToSchema)]
pub struct MeetingPage {
    pub data: Vec<Meeting>,
    pub total: i64,
}

/// A preset with its permissions.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct PresetView {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub permissions: Permissions,
}

/// A new participant.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ParticipantInput {
    pub name: String,
    #[serde(default)]
    pub picture: Option<String>,
    pub preset_name: String,
    pub custom_participant_id: String,
}

/// A participant with a fresh token.
#[derive(Debug, Serialize, ToSchema)]
pub struct ParticipantToken {
    #[serde(flatten)]
    pub participant: Participant,
    pub token: String,
}

/// A page of participants.
#[derive(Debug, Serialize, ToSchema)]
pub struct ParticipantPage {
    pub data: Vec<Participant>,
    pub total: i64,
}

async fn app_of(
    state: &AppState,
    authed: &Authed,
    tenant: Uuid,
    app: Uuid,
    write: bool,
) -> ApiResult<(Uuid, RealtimeApp)> {
    let (org, scope) = tenant_scope(state, authed, tenant).await?;
    authed.require(
        if write {
            Permission::ConfigWrite
        } else {
            Permission::ConfigRead
        },
        scope,
    )?;
    let app = state
        .config
        .realtime_app(app)
        .await?
        .filter(|a| a.tenant_id == tenant)
        .ok_or_else(ApiError::not_found)?;
    state.config.ensure_kit_presets(app.id, tenant).await?;
    Ok((org, app))
}

async fn meeting_of(state: &AppState, app: &RealtimeApp, id: &str) -> ApiResult<Meeting> {
    state
        .config
        .kit_meeting(id)
        .await?
        .filter(|m| m.app_id == app.id.to_string())
        .ok_or_else(ApiError::not_found)
}

fn status_of(status: Option<&str>) -> ApiResult<String> {
    match status.unwrap_or("ACTIVE") {
        s @ ("ACTIVE" | "INACTIVE") => Ok(s.to_owned()),
        _ => Err(ApiError::bad_request("status is ACTIVE or INACTIVE")),
    }
}

/// The app's meetings.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realtime/kit/{app}/meetings", tag = "realtime",
    params(("tenant" = Uuid, Path), ("app" = Uuid, Path), PageQuery), responses((status = 200, body = MeetingPage)))]
pub async fn meetings(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, app)): Path<(Uuid, Uuid)>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<MeetingPage>> {
    let (_, app) = app_of(&state, &authed, tenant, app, false).await?;
    let (offset, limit) = query.range();
    let (data, total) = state.config.kit_meetings(app.id, offset, limit).await?;
    Ok(Json(MeetingPage { data, total }))
}

/// Creates a meeting.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realtime/kit/{app}/meetings", tag = "realtime",
    request_body = MeetingInput, params(("tenant" = Uuid, Path), ("app" = Uuid, Path)),
    responses((status = 201, body = Meeting)))]
pub async fn create_meeting(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, app)): Path<(Uuid, Uuid)>,
    Json(input): Json<MeetingInput>,
) -> ApiResult<(StatusCode, Json<Meeting>)> {
    let (org, app) = app_of(&state, &authed, tenant, app, true).await?;
    let now = clock::format(clock::now());
    let meeting = Meeting {
        id: Uuid::now_v7().to_string(),
        app_id: app.id.to_string(),
        tenant_id: tenant.to_string(),
        title: input
            .title
            .unwrap_or_default()
            .trim()
            .chars()
            .take(200)
            .collect(),
        status: status_of(input.status.as_deref())?,
        record_on_start: input.record_on_start.unwrap_or(false),
        created_at: now.clone(),
        updated_at: now,
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "realtime.meeting.create",
        format!("meeting:{}", meeting.id),
    )
    .after(json!({ "title": meeting.title, "app": meeting.app_id }));
    state.config.put_kit_meeting(&meeting, entry).await?;
    Ok((StatusCode::CREATED, Json(meeting)))
}

/// One meeting.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realtime/kit/{app}/meetings/{meeting}", tag = "realtime",
    params(("tenant" = Uuid, Path), ("app" = Uuid, Path), ("meeting" = String, Path)), responses((status = 200, body = Meeting)))]
pub async fn meeting(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, app, id)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<Json<Meeting>> {
    let (_, app) = app_of(&state, &authed, tenant, app, false).await?;
    Ok(Json(meeting_of(&state, &app, &id).await?))
}

/// Changes a meeting; `INACTIVE` refuses joins.
#[utoipa::path(patch, path = "/api/v1/tenants/{tenant}/realtime/kit/{app}/meetings/{meeting}", tag = "realtime",
    request_body = MeetingInput, params(("tenant" = Uuid, Path), ("app" = Uuid, Path), ("meeting" = String, Path)),
    responses((status = 200, body = Meeting)))]
pub async fn update_meeting(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, app, id)): Path<(Uuid, Uuid, String)>,
    Json(input): Json<MeetingInput>,
) -> ApiResult<Json<Meeting>> {
    let (org, app) = app_of(&state, &authed, tenant, app, true).await?;
    let mut meeting = meeting_of(&state, &app, &id).await?;
    if let Some(title) = input.title {
        meeting.title = title.trim().chars().take(200).collect();
    }
    if input.status.is_some() {
        meeting.status = status_of(input.status.as_deref())?;
    }
    if let Some(record) = input.record_on_start {
        meeting.record_on_start = record;
    }
    meeting.updated_at = clock::format(clock::now());
    let entry = audit(
        &authed,
        org,
        tenant,
        "realtime.meeting.update",
        format!("meeting:{id}"),
    )
    .after(json!({ "title": meeting.title, "status": meeting.status }));
    state.config.put_kit_meeting(&meeting, entry).await?;
    Ok(Json(meeting))
}

fn preset_view(p: Preset) -> PresetView {
    PresetView {
        permissions: serde_json::from_str(&p.permissions).unwrap_or_default(),
        id: p.id,
        name: p.name,
    }
}

/// The app's presets.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realtime/kit/{app}/presets", tag = "realtime",
    params(("tenant" = Uuid, Path), ("app" = Uuid, Path)), responses((status = 200, body = Vec<PresetView>)))]
pub async fn presets(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, app)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Vec<PresetView>>> {
    let (_, app) = app_of(&state, &authed, tenant, app, false).await?;
    Ok(Json(
        state
            .config
            .kit_presets(app.id)
            .await?
            .into_iter()
            .map(preset_view)
            .collect(),
    ))
}

/// Creates or replaces a preset by name.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realtime/kit/{app}/presets", tag = "realtime",
    request_body = PresetView, params(("tenant" = Uuid, Path), ("app" = Uuid, Path)), responses((status = 201, body = PresetView)))]
pub async fn put_preset(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, app)): Path<(Uuid, Uuid)>,
    Json(input): Json<PresetView>,
) -> ApiResult<(StatusCode, Json<PresetView>)> {
    let (org, app) = app_of(&state, &authed, tenant, app, true).await?;
    let name = input.name.trim();
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ApiError::bad_request("name: 1–64 letters, digits, _ or -"));
    }
    if !matches!(
        input.permissions.waiting_room.as_str(),
        "" | "skip" | "wait"
    ) {
        return Err(ApiError::bad_request("waiting_room is skip or wait"));
    }
    let now = clock::format(clock::now());
    let preset = Preset {
        id: Uuid::now_v7().to_string(),
        app_id: app.id.to_string(),
        tenant_id: tenant.to_string(),
        name: name.to_owned(),
        permissions: serde_json::to_string(&input.permissions).unwrap_or_default(),
        created_at: now.clone(),
        updated_at: now,
    };
    let entry = audit(
        &authed,
        org,
        tenant,
        "realtime.preset.put",
        format!("preset:{}/{name}", app.id),
    )
    .after(json!({ "permissions": input.permissions }));
    state.config.put_kit_preset(&preset, entry).await?;
    let stored = state
        .config
        .kit_presets(app.id)
        .await?
        .into_iter()
        .find(|p| p.name == name)
        .ok_or_else(ApiError::not_found)?;
    Ok((StatusCode::CREATED, Json(preset_view(stored))))
}

/// Deletes a preset.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realtime/kit/{app}/presets/{preset}", tag = "realtime",
    params(("tenant" = Uuid, Path), ("app" = Uuid, Path), ("preset" = String, Path)), responses((status = 204)))]
pub async fn delete_preset(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, app, id)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<StatusCode> {
    let (org, app) = app_of(&state, &authed, tenant, app, true).await?;
    let entry = audit(
        &authed,
        org,
        tenant,
        "realtime.preset.delete",
        format!("preset:{}/{id}", app.id),
    );
    if state.config.delete_kit_preset(app.id, &id, entry).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found())
    }
}

/// A token for a participant (the current token version).
async fn participant_token(
    state: &AppState,
    app: &RealtimeApp,
    p: &Participant,
) -> ApiResult<String> {
    let master = super::realtime::master(state).await?;
    let claims = Claims {
        app: app.id.to_string(),
        tenant: app.tenant_id.to_string(),
        meeting: p.meeting_id.clone(),
        participant: p.id.clone(),
        version: p.token_version,
        exp: clock::now().unix_timestamp() + crate::kit::TOKEN_SECONDS,
    };
    Ok(crate::kit::token(&master, &claims))
}

/// Adds a participant and answers its token.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realtime/kit/{app}/meetings/{meeting}/participants",
    tag = "realtime", request_body = ParticipantInput,
    params(("tenant" = Uuid, Path), ("app" = Uuid, Path), ("meeting" = String, Path)),
    responses((status = 201, body = ParticipantToken)))]
pub async fn add_participant(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, app, meeting)): Path<(Uuid, Uuid, String)>,
    Json(input): Json<ParticipantInput>,
) -> ApiResult<(StatusCode, Json<ParticipantToken>)> {
    let (_, app) = app_of(&state, &authed, tenant, app, true).await?;
    let meeting = meeting_of(&state, &app, &meeting).await?;
    let presets = state.config.kit_presets(app.id).await?;
    if !presets.iter().any(|p| p.name == input.preset_name) {
        return Err(ApiError::bad_request(format!(
            "unknown preset {}",
            input.preset_name
        )));
    }
    let name = input.name.trim();
    if name.is_empty() || name.chars().count() > 100 || input.custom_participant_id.len() > 200 {
        return Err(ApiError::bad_request(
            "name: 1–100 characters; custom_participant_id: up to 200",
        ));
    }
    let participant = Participant {
        id: Uuid::now_v7().to_string(),
        meeting_id: meeting.id,
        tenant_id: tenant.to_string(),
        name: name.to_owned(),
        picture: input.picture,
        preset_name: input.preset_name,
        custom_participant_id: input.custom_participant_id,
        token_version: 1,
        created_at: clock::format(clock::now()),
    };
    state.config.add_kit_participant(&participant).await?;
    let token = participant_token(&state, &app, &participant).await?;
    Ok((
        StatusCode::CREATED,
        Json(ParticipantToken { participant, token }),
    ))
}

/// The meeting's participants.
#[utoipa::path(get, path = "/api/v1/tenants/{tenant}/realtime/kit/{app}/meetings/{meeting}/participants",
    tag = "realtime", params(("tenant" = Uuid, Path), ("app" = Uuid, Path), ("meeting" = String, Path), PageQuery),
    responses((status = 200, body = ParticipantPage)))]
pub async fn participants(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, app, meeting)): Path<(Uuid, Uuid, String)>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<ParticipantPage>> {
    let (_, app) = app_of(&state, &authed, tenant, app, false).await?;
    let meeting = meeting_of(&state, &app, &meeting).await?;
    let (offset, limit) = query.range();
    let (data, total) = state
        .config
        .kit_participants(&meeting.id, offset, limit)
        .await?;
    Ok(Json(ParticipantPage { data, total }))
}

async fn participant_of(
    state: &AppState,
    app: &RealtimeApp,
    meeting: &str,
    id: &str,
) -> ApiResult<Participant> {
    meeting_of(state, app, meeting).await?;
    state
        .config
        .kit_participant(id)
        .await?
        .filter(|p| p.meeting_id == meeting)
        .ok_or_else(ApiError::not_found)
}

/// A new token for a participant; older ones stop working.
#[utoipa::path(post, path = "/api/v1/tenants/{tenant}/realtime/kit/{app}/meetings/{meeting}/participants/{participant}/token",
    tag = "realtime", params(("tenant" = Uuid, Path), ("app" = Uuid, Path), ("meeting" = String, Path), ("participant" = String, Path)),
    responses((status = 200, body = ParticipantToken)))]
pub async fn refresh_token(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, app, meeting, id)): Path<(Uuid, Uuid, String, String)>,
) -> ApiResult<Json<ParticipantToken>> {
    let (_, app) = app_of(&state, &authed, tenant, app, true).await?;
    let mut participant = participant_of(&state, &app, &meeting, &id).await?;
    participant.token_version = state
        .config
        .bump_kit_token(&id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let token = participant_token(&state, &app, &participant).await?;
    Ok(Json(ParticipantToken { participant, token }))
}

/// Removes a participant: its token is refused from then on.
#[utoipa::path(delete, path = "/api/v1/tenants/{tenant}/realtime/kit/{app}/meetings/{meeting}/participants/{participant}",
    tag = "realtime", params(("tenant" = Uuid, Path), ("app" = Uuid, Path), ("meeting" = String, Path), ("participant" = String, Path)),
    responses((status = 204)))]
pub async fn delete_participant(
    State(state): State<AppStateRef>,
    authed: Authed,
    Path((tenant, app, meeting, id)): Path<(Uuid, Uuid, String, String)>,
) -> ApiResult<StatusCode> {
    let (_, app) = app_of(&state, &authed, tenant, app, true).await?;
    participant_of(&state, &app, &meeting, &id).await?;
    state.config.delete_kit_participant(&id).await?;
    state.realtime.rooms.with(&meeting, |room| {
        if let Some(member) = room.members.get(&id) {
            let _ = member.tx.try_send(json!({ "type": "kicked" }));
        }
    });
    Ok(StatusCode::NO_CONTENT)
}

/// The tenant routes.
pub fn routes() -> Router<AppStateRef> {
    let base = "/tenants/{tenant}/realtime/kit/{app}";
    Router::new()
        .route(
            &format!("{base}/meetings"),
            get(meetings).post(create_meeting),
        )
        .route(
            &format!("{base}/meetings/{{meeting}}"),
            get(meeting).patch(update_meeting),
        )
        .route(&format!("{base}/presets"), get(presets).post(put_preset))
        .route(
            &format!("{base}/presets/{{preset}}"),
            axum::routing::delete(delete_preset),
        )
        .route(
            &format!("{base}/meetings/{{meeting}}/participants"),
            get(participants).post(add_participant),
        )
        .route(
            &format!("{base}/meetings/{{meeting}}/participants/{{participant}}"),
            axum::routing::delete(delete_participant),
        )
        .route(
            &format!("{base}/meetings/{{meeting}}/participants/{{participant}}/token"),
            post(refresh_token),
        )
}

// ------------------------------------------------------------------------------ join

/// `token` as a query parameter (browsers cannot set WebSocket headers).
#[derive(Debug, Deserialize)]
pub struct JoinQuery {
    pub token: Option<String>,
}

/// Everything a joined participant needs.
struct Joined {
    claims: Claims,
    app: RealtimeApp,
    name: String,
    preset: String,
    permissions: Permissions,
}

async fn admit(state: &AppState, token: &str) -> Result<Joined, (StatusCode, &'static str)> {
    let denied = (StatusCode::UNAUTHORIZED, "invalid participant token");
    let master = super::realtime::master(state).await.map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "realtime is not configured",
        )
    })?;
    let claims = crate::kit::verify(&master, token, clock::now().unix_timestamp()).ok_or(denied)?;
    let participant = state
        .config
        .kit_participant(&claims.participant)
        .await
        .ok()
        .flatten()
        .ok_or(denied)?;
    if participant.token_version != claims.version || participant.meeting_id != claims.meeting {
        return Err(denied);
    }
    let meeting = state
        .config
        .kit_meeting(&claims.meeting)
        .await
        .ok()
        .flatten()
        .ok_or(denied)?;
    if meeting.status != "ACTIVE" {
        return Err((StatusCode::FORBIDDEN, "the meeting is not active"));
    }
    let app_id: Uuid = claims.app.parse().map_err(|_| denied)?;
    let app = state
        .config
        .realtime_app(app_id)
        .await
        .ok()
        .flatten()
        .ok_or(denied)?;
    let permissions = state
        .config
        .kit_presets(app.id)
        .await
        .ok()
        .and_then(|p| p.into_iter().find(|p| p.name == participant.preset_name))
        .map_or_else(Permissions::default, |p| {
            serde_json::from_str(&p.permissions).unwrap_or_default()
        });
    Ok(Joined {
        claims,
        app,
        name: participant.name,
        preset: participant.preset_name,
        permissions,
    })
}

/// `GET /realtime/v1/kit/join`: the participant's WebSocket.
pub async fn join(
    State(state): State<AppStateRef>,
    headers: HeaderMap,
    Query(query): Query<JoinQuery>,
    upgrade: WebSocketUpgrade,
) -> Response {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_owned)
        .or(query.token);
    let Some(token) = token else {
        return (StatusCode::UNAUTHORIZED, "token required").into_response();
    };
    match admit(&state, &token).await {
        Ok(joined) => upgrade.on_upgrade(move |socket| run(state, joined, socket)),
        Err((status, message)) => (status, message).into_response(),
    }
}

/// ICE servers for a participant: TURN through the first TURN key of the tenant, if any.
async fn ice_servers(state: &AppState, tenant: Uuid) -> Value {
    let Ok((keys, _)) = state.config.turn_keys(tenant, 0, 1).await else {
        return json!([]);
    };
    match keys.first() {
        Some(key) => super::realtime::issue(state, key, Some(crate::kit::TOKEN_SECONDS))
            .await
            .map_or_else(|_| json!([]), |s| json!(s)),
        None => json!([]),
    }
}

async fn sfu(
    state: &AppState,
    joined: &Joined,
    op: &str,
    session: &str,
    body: &Value,
) -> Result<Value, String> {
    let app = joined.app.id.to_string();
    let tenant = joined.app.tenant_id.to_string();
    match state
        .realtime
        .media
        .call((&app, &tenant), op, session, body)
        .await
    {
        Ok((status, body)) if status < 300 => Ok(body),
        Ok((status, body)) => Err(format!("SFU answered {status}: {body}")),
        Err(e) => Err(format!("{e:?}")),
    }
}

/// The participant's SFU session, created on first use.
async fn session_of(state: &AppState, joined: &Joined) -> Result<String, String> {
    let (meeting, me) = (&joined.claims.meeting, &joined.claims.participant);
    if let Some(s) = state.realtime.rooms.with(meeting, |r| {
        r.members.get(me).and_then(|m| m.session.clone())
    }) {
        return Ok(s);
    }
    let id = state
        .realtime
        .media
        .new_session_id(&joined.app.id.to_string(), None)
        .map_err(|e| format!("{e:?}"))?;
    sfu(state, joined, "sessions/new", &id, &json!({})).await?;
    state.realtime.rooms.with(meeting, |r| {
        if let Some(m) = r.members.get_mut(me) {
            m.session = Some(id.clone());
        }
    });
    Ok(id)
}

#[allow(clippy::too_many_lines)] // one arm per message type of the join protocol
async fn handle(
    state: &AppState,
    joined: &Joined,
    message: &Value,
) -> Result<Option<Value>, String> {
    let (meeting, me) = (&joined.claims.meeting, &joined.claims.participant);
    match message["type"].as_str().unwrap_or_default() {
        "publish" => {
            let tracks = message["tracks"].as_array().cloned().unwrap_or_default();
            for t in &tracks {
                if !joined
                    .permissions
                    .may_publish(t["source"].as_str().unwrap_or_default())
                {
                    return Err("not allowed to publish this source".into());
                }
            }
            let session = session_of(state, joined).await?;
            let local: Vec<Value> = tracks
                .iter()
                .map(|t| json!({ "location": "local", "mid": t["mid"], "trackName": format!("{me}:{}", t["source"].as_str().unwrap_or_default()) }))
                .collect();
            let answer = sfu(state, joined, "tracks/new", &session,
                &json!({ "sessionDescription": { "type": "offer", "sdp": message["sdp"] }, "tracks": local })).await?;
            let published: Vec<Track> = tracks
                .iter()
                .map(|t| Track {
                    participant: me.clone(),
                    track_name: format!("{me}:{}", t["source"].as_str().unwrap_or_default()),
                    kind: t["kind"].as_str().unwrap_or_default().to_owned(),
                    source: t["source"].as_str().unwrap_or_default().to_owned(),
                    mid: t["mid"].as_str().unwrap_or_default().to_owned(),
                })
                .collect();
            state.realtime.rooms.with(meeting, |r| {
                for t in &published {
                    r.tracks.retain(|x| x.track_name != t.track_name);
                    r.tracks.push(t.clone());
                    r.broadcast(me, &json!({ "type": "track_published", "track": t }));
                }
            });
            Ok(Some(
                json!({ "type": "answer", "sdp": answer["sessionDescription"]["sdp"] }),
            ))
        }
        "subscribe" => {
            let session = session_of(state, joined).await?;
            let wanted = message["tracks"].as_array().cloned().unwrap_or_default();
            let remote: Vec<Value> =
                state.realtime.rooms.with(meeting, |r| {
                    wanted
                    .iter()
                    .filter_map(|w| {
                        let name = w["trackName"].as_str()?;
                        let owner = r.tracks.iter().find(|t| t.track_name == name)?;
                        let source = r.members.get(&owner.participant)?.session.clone()?;
                        Some(json!({ "location": "remote", "sessionId": source, "trackName": name,
                            "simulcast": w.get("rid").map(|rid| json!({ "preferredRid": rid })) }))
                    })
                    .collect()
                });
            if remote.is_empty() {
                return Err("no such tracks".into());
            }
            let pulled = sfu(
                state,
                joined,
                "tracks/new",
                &session,
                &json!({ "tracks": remote }),
            )
            .await?;
            Ok(Some(
                json!({ "type": "offer", "sdp": pulled["sessionDescription"]["sdp"], "tracks": pulled["tracks"] }),
            ))
        }
        "answer" => {
            let session = session_of(state, joined).await?;
            sfu(
                state,
                joined,
                "renegotiate",
                &session,
                &json!({ "sessionDescription": { "type": "answer", "sdp": message["sdp"] } }),
            )
            .await?;
            Ok(None)
        }
        "unpublish" => {
            let session = session_of(state, joined).await?;
            let mids: Vec<String> = message["mids"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|m| m.as_str().map(str::to_owned))
                .collect();
            let tracks: Vec<Value> = mids.iter().map(|m| json!({ "mid": m })).collect();
            sfu(
                state,
                joined,
                "tracks/close",
                &session,
                &json!({ "tracks": tracks }),
            )
            .await?;
            state.realtime.rooms.with(meeting, |r| {
                let gone: Vec<Track> = r
                    .tracks
                    .iter()
                    .filter(|t| t.participant == *me && mids.contains(&t.mid))
                    .cloned()
                    .collect();
                r.tracks
                    .retain(|t| !(t.participant == *me && mids.contains(&t.mid)));
                for t in gone {
                    r.broadcast(me, &json!({ "type": "track_unpublished", "track": t }));
                }
            });
            Ok(None)
        }
        "chat" => {
            if !joined.permissions.can_send_chat {
                return Err("not allowed to chat".into());
            }
            let text: String = message["text"]
                .as_str()
                .unwrap_or_default()
                .chars()
                .take(4000)
                .collect();
            let event = json!({ "type": "chat", "from": me, "name": joined.name, "text": text, "at": clock::format(clock::now()) });
            state
                .realtime
                .rooms
                .with(meeting, |r| r.broadcast("", &event));
            Ok(None)
        }
        "record" => {
            if !joined.permissions.can_record {
                return Err("not allowed to record".into());
            }
            let bucket = message["bucket"].as_str().unwrap_or_default();
            let sessions: Vec<String> = state.realtime.rooms.with(meeting, |r| {
                r.members
                    .values()
                    .filter_map(|m| m.session.clone())
                    .collect()
            });
            let mut recordings = Vec::new();
            for session in sessions {
                let body = json!({ "bucket": bucket, "prefix": format!("meetings/{meeting}/") });
                if let Ok((_, Json(out))) =
                    super::realtime_sfu::start_recording(state, &joined.app, &session, &body).await
                {
                    recordings.push(json!({ "session": session, "recording": out["recording"] }));
                }
            }
            let event = json!({ "type": "recording_started", "recordings": recordings });
            state
                .realtime
                .rooms
                .with(meeting, |r| r.broadcast("", &event));
            Ok(None)
        }
        "kick" => {
            if !joined.permissions.can_kick {
                return Err("not allowed to kick".into());
            }
            let target = message["participant"].as_str().unwrap_or_default();
            state.realtime.rooms.with(meeting, |r| {
                if let Some(m) = r.members.get(target) {
                    let _ = m.tx.try_send(json!({ "type": "kicked" }));
                }
            });
            Ok(None)
        }
        other => Err(format!("unknown message type {other}")),
    }
}

async fn run(state: AppStateRef, joined: Joined, mut socket: WebSocket) {
    let (meeting, me) = (
        joined.claims.meeting.clone(),
        joined.claims.participant.clone(),
    );
    let (tx, mut rx) = mpsc::channel::<Value>(64);
    let (roster, tracks) = state.realtime.rooms.with(&meeting, |r| {
        // A second connection with the same participant replaces the first.
        if let Some(old) = r.members.remove(&me) {
            let _ = old.tx.try_send(json!({ "type": "kicked" }));
        }
        r.members.insert(me.clone(), Member {
            name: joined.name.clone(),
            preset: joined.preset.clone(),
            permissions: joined.permissions.clone(),
            tx,
            session: None,
        });
        r.broadcast(&me, &json!({ "type": "participant_joined", "participant": { "id": me, "name": joined.name, "preset": joined.preset } }));
        (r.roster(), r.tracks.clone())
    });
    let tenant = joined.app.tenant_id;
    let welcome = json!({
        "type": "joined",
        "self": { "id": me, "name": joined.name, "preset": joined.preset, "permissions": joined.permissions },
        "participants": roster,
        "tracks": tracks,
        "iceServers": ice_servers(&state, tenant).await,
    });
    if socket
        .send(Message::Text(welcome.to_string().into()))
        .await
        .is_err()
    {
        leave(&state, &joined).await;
        return;
    }
    loop {
        tokio::select! {
            incoming = socket.recv() => {
                let Some(Ok(message)) = incoming else { break };
                let Message::Text(text) = message else { continue };
                let Ok(value) = serde_json::from_str::<Value>(&text) else { continue };
                if value["type"] == "leave" {
                    break;
                }
                let reply = match handle(&state, &joined, &value).await {
                    Ok(Some(reply)) => reply,
                    Ok(None) => continue,
                    Err(message) => json!({ "type": "error", "code": "refused", "message": message, "for": value["type"] }),
                };
                if socket.send(Message::Text(reply.to_string().into())).await.is_err() {
                    break;
                }
            }
            event = rx.recv() => {
                let Some(event) = event else { break };
                let kicked = event["type"] == "kicked";
                if socket.send(Message::Text(event.to_string().into())).await.is_err() || kicked {
                    break;
                }
            }
        }
    }
    leave(&state, &joined).await;
}

async fn leave(state: &AppState, joined: &Joined) {
    let (meeting, me) = (&joined.claims.meeting, &joined.claims.participant);
    let session = state.realtime.rooms.with(meeting, |r| {
        let member = r.members.remove(me)?;
        let gone: Vec<Track> = r
            .tracks
            .iter()
            .filter(|t| t.participant == *me)
            .cloned()
            .collect();
        r.tracks.retain(|t| t.participant != *me);
        for t in gone {
            r.broadcast(me, &json!({ "type": "track_unpublished", "track": t }));
        }
        r.broadcast(
            me,
            &json!({ "type": "participant_left", "participant": me }),
        );
        member.session
    });
    if let Some(session) = session {
        let _ = sfu(state, joined, "close", &session, &json!({})).await;
    }
}

/// The join route (no session: the participant token authenticates).
pub fn public_router() -> Router<AppStateRef> {
    Router::new().route("/realtime/v1/kit/join", get(join))
}
