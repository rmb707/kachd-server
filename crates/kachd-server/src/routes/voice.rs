//! Voice channels (participants, join/leave) and LiveKit token minting.

use axum::{
    body::Bytes,
    extract::State,
    routing::{get, post},
    Router,
};
use chrono::{DateTime, Utc};
use kachd_protocol::{
    realtime::WsServerEvent,
    voice::{LiveKitTokenRequest, LiveKitTokenResponse, VoiceJoinRequest, VoiceParticipant},
};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    auth::AuthUser,
    domain::{dm, users},
    error::{ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiPath},
    livekit::{self, VideoGrant},
    perms::{self, ChannelAccess, SEND_MESSAGES},
    realtime::Topic,
    state::AppState,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/livekit/token", post(livekit_token))
        .route("/api/v1/voice/{channel_id}/participants", get(participants))
        .route("/api/v1/voice/{channel_id}/join", post(join))
        .route("/api/v1/voice/{channel_id}/leave", post(leave))
}

pub fn channel_room(channel_id: Uuid) -> String {
    format!("kachd-ch-{channel_id}")
}

async fn voice_access(state: &AppState, channel_id: Uuid, user: Uuid) -> ApiResult<ChannelAccess> {
    let access = perms::channel_access(&state.db, channel_id, user).await?;
    if !matches!(access.channel.kind.as_str(), "voice" | "stage") {
        return Err(ApiError::invalid("wrong_channel_kind", "This is not a voice channel"));
    }
    Ok(access)
}

async fn livekit_token(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<LiveKitTokenRequest>,
) -> Reply<LiveKitTokenResponse> {
    let lk = state
        .config
        .livekit
        .clone()
        .ok_or_else(|| ApiError::unavailable("livekit_not_configured", "Voice and video are not configured on this instance"))?;
    let (room, can_publish) = match req.room_kind.as_str() {
        "channel" => {
            let access = voice_access(&state, req.target_id, user.user_id).await?;
            (channel_room(req.target_id), access.has(SEND_MESSAGES))
        }
        "dm_call" => {
            let row: Option<(Uuid, String, String)> =
                sqlx::query_as("SELECT conversation_id, room_name, status FROM dm_calls WHERE id = $1")
                    .bind(req.target_id)
                    .fetch_optional(&state.db)
                    .await?;
            let (conversation_id, room_name, status) = row.ok_or_else(|| ApiError::not_found("Call"))?;
            dm::require_participant(&state.db, conversation_id, user.user_id)
                .await
                .map_err(|_| ApiError::not_found("Call"))?;
            if !matches!(status.as_str(), "ringing" | "active") {
                return Err(ApiError::conflict("call_not_active", "This call has ended"));
            }
            (room_name, true)
        }
        _ => return Err(ApiError::invalid("invalid_room_kind", "roomKind must be channel or dm_call")),
    };
    let me = users::load_user(&state.db, user.user_id).await?;
    let identity = user.user_id.to_string();
    let grant = VideoGrant {
        room: room.clone(),
        room_join: true,
        can_publish,
        can_subscribe: true,
        can_publish_data: can_publish,
    };
    let token = livekit::mint_token(
        &lk.api_key,
        &lk.api_secret,
        &identity,
        &me.display_name,
        &grant,
        Utc::now().timestamp(),
        livekit::DEFAULT_TTL_SECS,
    );
    ok(LiveKitTokenResponse { url: lk.url, room_name: room, token, identity })
}

#[derive(sqlx::FromRow)]
struct ParticipantRow {
    user_id: Uuid,
    username: String,
    display_name: String,
    avatar_url: Option<String>,
    muted: bool,
    deafened: bool,
    video_enabled: bool,
    joined_at: DateTime<Utc>,
}

async fn list_participants(state: &AppState, channel_id: Uuid) -> ApiResult<Vec<VoiceParticipant>> {
    let rows: Vec<ParticipantRow> = sqlx::query_as(
        "SELECT v.user_id, u.username, u.display_name, u.avatar_url, v.muted, v.deafened, v.video_enabled, v.joined_at
         FROM voice_participants v JOIN users u ON u.id = v.user_id
         WHERE v.channel_id = $1 ORDER BY v.joined_at, v.user_id",
    )
    .bind(channel_id)
    .fetch_all(&state.db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| VoiceParticipant {
            user_id: r.user_id,
            username: r.username,
            display_name: r.display_name,
            avatar_url: r.avatar_url,
            muted: r.muted,
            deafened: r.deafened,
            video_enabled: r.video_enabled,
            joined_at: r.joined_at,
        })
        .collect())
}

/// Broadcasts the current participant list of a voice channel.
async fn publish_participants(state: &AppState, channel_id: Uuid) -> ApiResult<Vec<VoiceParticipant>> {
    let community_id: Option<Uuid> = sqlx::query_scalar("SELECT community_id FROM channels WHERE id = $1")
        .bind(channel_id)
        .fetch_optional(&state.db)
        .await?;
    let participants = list_participants(state, channel_id).await?;
    let mut topics = vec![Topic::Channel(channel_id)];
    if let Some(c) = community_id {
        topics.push(Topic::Community(c));
    }
    state.hub.publish(
        &topics,
        &WsServerEvent::VoiceParticipantsUpdated { channel_id, participants: participants.clone() },
    );
    Ok(participants)
}

async fn participants(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(channel_id): ApiPath<Uuid>,
) -> Reply<Vec<VoiceParticipant>> {
    voice_access(&state, channel_id, user.user_id).await?;
    ok(list_participants(&state, channel_id).await?)
}

async fn join(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(channel_id): ApiPath<Uuid>,
    body: Bytes,
) -> Reply<Vec<VoiceParticipant>> {
    let access = voice_access(&state, channel_id, user.user_id).await?;
    let req: VoiceJoinRequest = if body.is_empty() {
        VoiceJoinRequest { muted: None, deafened: None, video_enabled: None }
    } else {
        serde_json::from_slice(&body).map_err(|e| ApiError::invalid("invalid_json", e.to_string()))?
    };
    // Members who cannot speak (viewers / timed out) join muted without video.
    let can_speak = access.has(SEND_MESSAGES);
    let muted = req.muted.unwrap_or(false) || !can_speak;
    let video = req.video_enabled.unwrap_or(false) && can_speak;
    let mut tx = state.db.begin().await?;
    // One voice channel per user: leaving any other channel first.
    let previous: Vec<Uuid> = sqlx::query_scalar(
        "DELETE FROM voice_participants WHERE user_id = $1 AND channel_id <> $2 RETURNING channel_id",
    )
    .bind(user.user_id)
    .bind(channel_id)
    .fetch_all(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO voice_participants (channel_id, user_id, muted, deafened, video_enabled) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (channel_id, user_id) DO UPDATE SET muted = EXCLUDED.muted, deafened = EXCLUDED.deafened,
             video_enabled = EXCLUDED.video_enabled",
    )
    .bind(channel_id)
    .bind(user.user_id)
    .bind(muted)
    .bind(req.deafened.unwrap_or(false))
    .bind(video)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    for prev in previous {
        publish_participants(&state, prev).await?;
    }
    ok(publish_participants(&state, channel_id).await?)
}

async fn leave(State(state): State<AppState>, user: AuthUser, ApiPath(channel_id): ApiPath<Uuid>) -> Reply<Value> {
    // Leaving is allowed even after losing access (e.g. kicked mid-call).
    let res = sqlx::query("DELETE FROM voice_participants WHERE channel_id = $1 AND user_id = $2")
        .bind(channel_id)
        .bind(user.user_id)
        .execute(&state.db)
        .await?;
    let left = res.rows_affected() > 0;
    if left {
        publish_participants(&state, channel_id).await?;
    }
    ok(json!({ "left": left, "channelId": channel_id }))
}
