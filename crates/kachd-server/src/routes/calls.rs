//! DM / group-DM calls: start, accept, reject, end, list.
//!
//! Media flows through LiveKit (`POST /api/v1/livekit/token` with
//! `roomKind = "dm_call"`); this module owns call signalling state only.
//! Calls still ringing after 60 seconds are treated as ended (missed).

use axum::{
    extract::State,
    routing::{get, post},
    Router,
};
use chrono::{DateTime, Utc};
use kachd_protocol::{
    realtime::WsServerEvent,
    voice::{DmCallInfo, StartDmCallRequest},
};
use uuid::Uuid;

use crate::{
    auth::AuthUser,
    domain::{
        dm,
        notify::{self, NewNotification},
        users,
    },
    error::{is_unique_violation, ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiPath},
    realtime::Topic,
    routes::dms::ensure_not_blocked,
    state::AppState,
};

pub const RING_TIMEOUT_SECS: i64 = 60;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/dm-calls", get(list_calls).post(start_call))
        .route("/api/v1/dm-calls/{call_id}/accept", post(accept_call))
        .route("/api/v1/dm-calls/{call_id}/reject", post(reject_call))
        .route("/api/v1/dm-calls/{call_id}/end", post(end_call))
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct CallRow {
    id: Uuid,
    conversation_id: Uuid,
    initiated_by: Uuid,
    status: String,
    video: bool,
    room_name: String,
    participant_ids: Vec<Uuid>,
    started_at: DateTime<Utc>,
    ended_at: Option<DateTime<Utc>>,
}

const CALL_COLS: &str = "id, conversation_id, initiated_by, status, video, room_name, participant_ids, started_at, ended_at";

impl CallRow {
    fn info(self) -> DmCallInfo {
        DmCallInfo {
            id: self.id,
            conversation_id: self.conversation_id,
            initiated_by: self.initiated_by,
            status: self.status,
            video: self.video,
            room_name: self.room_name,
            participant_ids: self.participant_ids,
            started_at: self.started_at,
            ended_at: self.ended_at,
        }
    }
}

/// Marks unanswered calls older than the ring timeout as ended.
async fn expire_stale(state: &AppState, conversation_ids: &[Uuid]) -> ApiResult<()> {
    sqlx::query(
        "UPDATE dm_calls SET status = 'ended', ended_at = now()
         WHERE conversation_id = ANY($1) AND status = 'ringing' AND started_at < now() - make_interval(secs => $2)",
    )
    .bind(conversation_ids)
    .bind(RING_TIMEOUT_SECS as f64)
    .execute(&state.db)
    .await?;
    Ok(())
}

async fn publish(state: &AppState, call: &DmCallInfo) -> ApiResult<()> {
    let participants = dm::active_participants(&state.db, call.conversation_id).await?;
    let topics: Vec<Topic> = participants.into_iter().map(Topic::User).collect();
    state.hub.publish(&topics, &WsServerEvent::CallUpdated { call: call.clone() });
    Ok(())
}

async fn list_calls(State(state): State<AppState>, user: AuthUser) -> Reply<Vec<DmCallInfo>> {
    let convs: Vec<Uuid> =
        sqlx::query_scalar("SELECT conversation_id FROM dm_participants WHERE user_id = $1 AND left_at IS NULL")
            .bind(user.user_id)
            .fetch_all(&state.db)
            .await?;
    expire_stale(&state, &convs).await?;
    let rows: Vec<CallRow> = sqlx::query_as(&format!(
        "SELECT {CALL_COLS} FROM dm_calls WHERE conversation_id = ANY($1)
         ORDER BY (status IN ('ringing', 'active')) DESC, started_at DESC LIMIT 50"
    ))
    .bind(&convs)
    .fetch_all(&state.db)
    .await?;
    ok(rows.into_iter().map(CallRow::info).collect())
}

async fn start_call(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<StartDmCallRequest>,
) -> Reply<DmCallInfo> {
    let me = user.user_id;
    let conv = dm::require_participant(&state.db, req.conversation_id, me).await?;
    ensure_not_blocked(&state, &conv, me).await?;
    expire_stale(&state, &[conv.id]).await?;
    let id = Uuid::new_v4();
    let row: CallRow = sqlx::query_as(&format!(
        "INSERT INTO dm_calls (id, conversation_id, initiated_by, video, room_name, participant_ids)
         VALUES ($1, $2, $3, $4, $5, ARRAY[$3]::uuid[]) RETURNING {CALL_COLS}"
    ))
    .bind(id)
    .bind(conv.id)
    .bind(me)
    .bind(req.video.unwrap_or(false))
    .bind(format!("kachd-call-{id}"))
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        if is_unique_violation(&e) {
            ApiError::conflict("call_in_progress", "A call is already in progress in this conversation")
        } else {
            e.into()
        }
    })?;
    let info = row.info();
    publish(&state, &info).await?;
    let caller = users::load_user(&state.db, me).await?;
    for p in dm::active_participants(&state.db, conv.id).await?.into_iter().filter(|p| *p != me) {
        notify::notify(
            &state,
            NewNotification {
                user_id: p,
                kind: "call",
                title: format!("{} is calling", caller.display_name),
                body: if info.video { "Incoming video call".into() } else { "Incoming voice call".into() },
                actor_id: Some(me),
                conversation_id: Some(conv.id),
                ..Default::default()
            },
        )
        .await?;
    }
    ok(info)
}

/// Loads a call the caller participates in, after applying ring expiry.
async fn load_call(state: &AppState, call_id: Uuid, me: Uuid) -> ApiResult<CallRow> {
    let conv: Uuid = sqlx::query_scalar("SELECT conversation_id FROM dm_calls WHERE id = $1")
        .bind(call_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("Call"))?;
    dm::require_participant(&state.db, conv, me).await.map_err(|_| ApiError::not_found("Call"))?;
    expire_stale(state, &[conv]).await?;
    Ok(sqlx::query_as(&format!("SELECT {CALL_COLS} FROM dm_calls WHERE id = $1"))
        .bind(call_id)
        .fetch_one(&state.db)
        .await?)
}

async fn transition(state: &AppState, call_id: Uuid, sql: &str, me: Uuid) -> ApiResult<DmCallInfo> {
    let row: CallRow = sqlx::query_as(&format!("{sql} RETURNING {CALL_COLS}"))
        .bind(call_id)
        .bind(me)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::conflict("call_not_live", "The call is no longer in a state that allows this"))?;
    let info = row.info();
    publish(state, &info).await?;
    Ok(info)
}

async fn accept_call(State(state): State<AppState>, user: AuthUser, ApiPath(call_id): ApiPath<Uuid>) -> Reply<DmCallInfo> {
    let call = load_call(&state, call_id, user.user_id).await?;
    if call.initiated_by == user.user_id {
        return Err(ApiError::invalid("own_call", "You cannot accept your own call"));
    }
    ok(transition(
        &state,
        call_id,
        "UPDATE dm_calls SET status = 'active', answered_at = COALESCE(answered_at, now()),
             participant_ids = CASE WHEN $2 = ANY(participant_ids) THEN participant_ids ELSE array_append(participant_ids, $2) END
         WHERE id = $1 AND status IN ('ringing', 'active')",
        user.user_id,
    )
    .await?)
}

async fn reject_call(State(state): State<AppState>, user: AuthUser, ApiPath(call_id): ApiPath<Uuid>) -> Reply<DmCallInfo> {
    load_call(&state, call_id, user.user_id).await?;
    // The caller "rejecting" their own ringing call cancels it (ended).
    ok(transition(
        &state,
        call_id,
        "UPDATE dm_calls SET status = CASE WHEN initiated_by = $2 THEN 'ended' ELSE 'rejected' END, ended_at = now()
         WHERE id = $1 AND status = 'ringing'",
        user.user_id,
    )
    .await?)
}

async fn end_call(State(state): State<AppState>, user: AuthUser, ApiPath(call_id): ApiPath<Uuid>) -> Reply<DmCallInfo> {
    load_call(&state, call_id, user.user_id).await?;
    ok(transition(
        &state,
        call_id,
        "UPDATE dm_calls SET status = 'ended', ended_at = now() WHERE id = $1 AND status IN ('ringing', 'active') AND $2::uuid IS NOT NULL",
        user.user_id,
    )
    .await?)
}
