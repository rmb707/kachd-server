//! Channel polls: create (as a message), list, vote and clear votes.

use axum::{
    extract::State,
    routing::{get, post},
    Router,
};
use chrono::{DateTime, Duration, Utc};
use kachd_protocol::{
    messaging::{CreatePollRequest, PollInfo, VotePollRequest},
    realtime::WsServerEvent,
};
use uuid::Uuid;

use super::messages::bypasses_slowmode;
use crate::{
    auth::AuthUser,
    domain::messages::{self, PostMessage},
    error::{ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiPath},
    perms,
    realtime::Topic,
    state::AppState,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/channels/{id}/polls", get(list_polls).post(create_poll))
        .route("/api/v1/channels/{id}/polls/{poll_id}/vote", post(vote).delete(clear_vote))
}

const MAX_POLL_SECONDS: i64 = 30 * 24 * 3600;

async fn poll_info(state: &AppState, viewer: Uuid, poll_id: Uuid) -> ApiResult<PollInfo> {
    messages::load_polls(&state.db, viewer, &[poll_id])
        .await?
        .remove(&poll_id)
        .ok_or_else(|| ApiError::not_found("Poll"))
}

/// Broadcasts a viewer-neutral poll (`votedByMe` is false for everyone; clients keep their own).
async fn publish_poll(state: &AppState, channel_id: Uuid, poll_id: Uuid) -> ApiResult<()> {
    let poll = poll_info(state, Uuid::nil(), poll_id).await?;
    state.hub.publish(&[Topic::Channel(channel_id)], &WsServerEvent::PollUpdated { poll });
    Ok(())
}

async fn list_polls(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<Vec<PollInfo>> {
    perms::channel_access(&state.db, id, user.user_id).await?;
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT p.id FROM polls p LEFT JOIN messages m ON m.id = p.message_id
         WHERE p.channel_id = $1 AND (m.id IS NULL OR m.deleted_at IS NULL)
         ORDER BY p.created_at DESC LIMIT 100",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    let mut map = messages::load_polls(&state.db, user.user_id, &ids).await?;
    ok(ids.iter().filter_map(|i| map.remove(i)).collect())
}

async fn create_poll(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreatePollRequest>,
) -> Reply<PollInfo> {
    let access = perms::channel_access(&state.db, id, user.user_id).await?;
    access.require_send()?;
    let question = req.question.trim().to_string();
    if question.is_empty() || question.chars().count() > 300 {
        return Err(ApiError::invalid("invalid_question", "Poll question must be 1-300 characters"));
    }
    let options: Vec<String> = req.options.iter().map(|o| o.trim().to_string()).collect();
    if !(2..=10).contains(&options.len()) {
        return Err(ApiError::invalid("invalid_options", "A poll needs 2-10 options"));
    }
    if options.iter().any(|o| o.is_empty() || o.chars().count() > 100) {
        return Err(ApiError::invalid("invalid_options", "Poll options must be 1-100 characters"));
    }
    let expires_at: Option<DateTime<Utc>> = match req.expires_in_seconds {
        None => None,
        Some(s) if (60..=MAX_POLL_SECONDS).contains(&s) => Some(Utc::now() + Duration::seconds(s)),
        Some(_) => return Err(ApiError::invalid("invalid_expiry", "expiresInSeconds must be between 60 and 2592000")),
    };
    let message = messages::post_channel_message(
        &state,
        &access.channel,
        PostMessage {
            author_id: user.user_id,
            content: question.clone(),
            bypass_slowmode: bypasses_slowmode(&access),
            ..Default::default()
        },
    )
    .await?;
    let mut tx = state.db.begin().await?;
    let poll_id: Uuid = sqlx::query_scalar(
        "INSERT INTO polls (channel_id, message_id, created_by, question, allow_multiple, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(id)
    .bind(message.id)
    .bind(user.user_id)
    .bind(&question)
    .bind(req.allow_multiple.unwrap_or(false))
    .bind(expires_at)
    .fetch_one(&mut *tx)
    .await?;
    for (pos, label) in options.iter().enumerate() {
        sqlx::query("INSERT INTO poll_options (poll_id, label, position) VALUES ($1, $2, $3)")
            .bind(poll_id)
            .bind(label)
            .bind(pos as i32)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    let item = messages::get(&state, user.user_id, message.id).await?;
    state.hub.publish(&[Topic::Channel(id)], &WsServerEvent::MessageUpdated { message: item });
    publish_poll(&state, id, poll_id).await?;
    ok(poll_info(&state, user.user_id, poll_id).await?)
}

/// Loads `(allow_multiple, open)` for a poll that must belong to the channel.
async fn poll_state(state: &AppState, channel_id: Uuid, poll_id: Uuid) -> ApiResult<(bool, bool)> {
    let row: Option<(bool, bool)> = sqlx::query_as(
        "SELECT allow_multiple, NOT closed AND (expires_at IS NULL OR expires_at > now()) FROM polls WHERE id = $1 AND channel_id = $2",
    )
    .bind(poll_id)
    .bind(channel_id)
    .fetch_optional(&state.db)
    .await?;
    row.ok_or_else(|| ApiError::not_found("Poll"))
}

async fn vote(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath((id, poll_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(req): ApiJson<VotePollRequest>,
) -> Reply<PollInfo> {
    let access = perms::channel_access(&state.db, id, user.user_id).await?;
    access.require_send()?;
    let (allow_multiple, open) = poll_state(&state, id, poll_id).await?;
    if !open {
        return Err(ApiError::conflict("poll_closed", "This poll is closed"));
    }
    let mut option_ids = req.option_ids.clone();
    option_ids.sort();
    option_ids.dedup();
    if option_ids.is_empty() {
        return Err(ApiError::invalid("invalid_options", "optionIds must not be empty"));
    }
    if !allow_multiple && option_ids.len() > 1 {
        return Err(ApiError::invalid("single_choice", "This poll allows only one choice"));
    }
    let valid: i64 = sqlx::query_scalar("SELECT count(*) FROM poll_options WHERE poll_id = $1 AND id = ANY($2)")
        .bind(poll_id)
        .bind(&option_ids)
        .fetch_one(&state.db)
        .await?;
    if valid as usize != option_ids.len() {
        return Err(ApiError::invalid("invalid_options", "optionIds must belong to this poll"));
    }
    let mut tx = state.db.begin().await?;
    sqlx::query("DELETE FROM poll_votes WHERE poll_id = $1 AND user_id = $2")
        .bind(poll_id)
        .bind(user.user_id)
        .execute(&mut *tx)
        .await?;
    for o in &option_ids {
        sqlx::query("INSERT INTO poll_votes (poll_id, option_id, user_id) VALUES ($1, $2, $3)")
            .bind(poll_id)
            .bind(o)
            .bind(user.user_id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    publish_poll(&state, id, poll_id).await?;
    ok(poll_info(&state, user.user_id, poll_id).await?)
}

async fn clear_vote(State(state): State<AppState>, user: AuthUser, ApiPath((id, poll_id)): ApiPath<(Uuid, Uuid)>) -> Reply<PollInfo> {
    let access = perms::channel_access(&state.db, id, user.user_id).await?;
    access.require_send()?;
    let (_, open) = poll_state(&state, id, poll_id).await?;
    if !open {
        return Err(ApiError::conflict("poll_closed", "This poll is closed"));
    }
    sqlx::query("DELETE FROM poll_votes WHERE poll_id = $1 AND user_id = $2")
        .bind(poll_id)
        .bind(user.user_id)
        .execute(&state.db)
        .await?;
    publish_poll(&state, id, poll_id).await?;
    ok(poll_info(&state, user.user_id, poll_id).await?)
}
