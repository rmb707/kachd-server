//! Channel messages: cursor-paginated timeline, send/edit/delete, pins,
//! reactions and read markers.

use axum::{
    body::Bytes,
    extract::State,
    routing::{get, patch, post},
    Router,
};
use chrono::{DateTime, Utc};
use kachd_protocol::{
    messaging::{EditMessageRequest, MarkReadRequest, MessageItem, SendMessageRequest, ToggleReactionRequest},
    realtime::WsServerEvent,
    Page, Permission,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    auth::AuthUser,
    domain::{
        automod, community,
        messages::{self, MessageRow, PostMessage, MAX_CONTENT_CHARS, MESSAGE_COLS},
    },
    error::{ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiPath, ApiQuery},
    perms::{self, ChannelAccess},
    realtime::Topic,
    state::AppState,
    util,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/channels/{id}/messages", get(list_messages).post(send_message))
        .route("/api/v1/channels/{id}/messages/{msg_id}", patch(edit_message).delete(delete_message))
        .route("/api/v1/channels/{id}/messages/{msg_id}/pin", post(pin).delete(unpin))
        .route("/api/v1/channels/{id}/messages/{msg_id}/reactions", post(toggle_reaction).delete(remove_reaction))
        .route("/api/v1/channels/{id}/read", post(mark_read))
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    /// Clients may send the opaque `nextCursor` as `cursor` or `before`.
    #[serde(alias = "cursor")]
    pub before: Option<Uuid>,
    pub limit: Option<i64>,
    pub pinned: Option<bool>,
}

/// Loads one page (newest first) of a channel timeline or a thread timeline.
pub(crate) async fn page_messages(
    state: &AppState,
    viewer: Uuid,
    channel_id: Uuid,
    thread_id: Option<Uuid>,
    q: &ListQuery,
) -> ApiResult<Page<MessageItem>> {
    let limit = util::page_limit(q.limit, 50, 100);
    if let Some(before) = q.before {
        let ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM messages WHERE id = $1 AND channel_id = $2 AND thread_id IS NOT DISTINCT FROM $3)",
        )
        .bind(before)
        .bind(channel_id)
        .bind(thread_id)
        .fetch_one(&state.db)
        .await?;
        if !ok {
            return Err(ApiError::invalid("invalid_cursor", "before must reference a message in this timeline"));
        }
    }
    let rows: Vec<MessageRow> = sqlx::query_as(&format!(
        "SELECT {MESSAGE_COLS} FROM messages m
         WHERE m.channel_id = $1 AND m.thread_id IS NOT DISTINCT FROM $2
           AND ($3::uuid IS NULL OR (m.created_at, m.id) < (SELECT c.created_at, c.id FROM messages c WHERE c.id = $3))
           AND (NOT $4 OR (m.pinned AND m.deleted_at IS NULL))
           AND NOT EXISTS (SELECT 1 FROM user_blocks b WHERE b.blocker_id = $5 AND b.blocked_id = m.author_id)
         ORDER BY m.created_at DESC, m.id DESC LIMIT $6"
    ))
    .bind(channel_id)
    .bind(thread_id)
    .bind(q.before)
    .bind(q.pinned.unwrap_or(false))
    .bind(viewer)
    .bind(limit + 1)
    .fetch_all(&state.db)
    .await?;
    let mut rows = rows;
    let has_more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    let next = if has_more { rows.last().map(|r| r.id.to_string()) } else { None };
    let items = messages::hydrate(state, viewer, rows).await?;
    Ok(Page::new(items, next))
}

async fn list_messages(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<ListQuery>,
) -> Reply<Page<MessageItem>> {
    perms::channel_access(&state.db, id, user.user_id).await?;
    ok(page_messages(&state, user.user_id, id, None, &q).await?)
}

/// Moderators (manage channels / delete messages) bypass slowmode.
pub(crate) fn bypasses_slowmode(access: &ChannelAccess) -> bool {
    access.has(Permission::MANAGE_CHANNELS) || access.has(Permission::DELETE_MESSAGES)
}

async fn send_message(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<SendMessageRequest>,
) -> Reply<MessageItem> {
    let access = perms::channel_access(&state.db, id, user.user_id).await?;
    access.require_send()?;
    let item = messages::post_channel_message(
        &state,
        &access.channel,
        PostMessage {
            author_id: user.user_id,
            content: req.content,
            reply_to_id: req.reply_to_id,
            attachment_ids: req.attachment_ids.unwrap_or_default(),
            client_nonce: req.client_nonce,
            bypass_slowmode: bypasses_slowmode(&access),
            ..Default::default()
        },
    )
    .await?;
    ok(item)
}

/// Loads a message that must belong to `channel_id`.
async fn message_in_channel(state: &AppState, channel_id: Uuid, msg_id: Uuid) -> ApiResult<MessageRow> {
    let row = messages::load_row(&state.db, msg_id).await?;
    if row.channel_id != channel_id {
        return Err(ApiError::not_found("Message"));
    }
    Ok(row)
}

fn publish_updated(state: &AppState, item: &MessageItem) {
    state.hub.publish(&[Topic::Channel(item.channel_id)], &WsServerEvent::MessageUpdated { message: item.clone() });
}

async fn edit_message(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath((id, msg_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(req): ApiJson<EditMessageRequest>,
) -> Reply<MessageItem> {
    let access = perms::channel_access(&state.db, id, user.user_id).await?;
    let row = message_in_channel(&state, id, msg_id).await?;
    if row.deleted_at.is_some() {
        return Err(ApiError::not_found("Message"));
    }
    if row.author_id != user.user_id {
        return Err(ApiError::forbidden("Only the author can edit a message"));
    }
    if access.member.is_timed_out() {
        return Err(ApiError::forbidden_code("timed_out", "You are timed out in this community"));
    }
    let content = req.content.trim().to_string();
    if content.chars().count() > MAX_CONTENT_CHARS {
        return Err(ApiError::invalid("content_too_long", "Message content exceeds 4000 characters"));
    }
    let has_attachments: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM attachments WHERE message_id = $1 AND status = 'attached')")
            .bind(msg_id)
            .fetch_one(&state.db)
            .await?;
    if content.is_empty() && !has_attachments {
        return Err(ApiError::invalid("empty_message", "Message must have content or attachments"));
    }
    let mut flagged = false;
    if !content.is_empty() {
        let outcome = automod::evaluate(&state.db, access.channel.community_id, &content).await?;
        if let Some(rule) = outcome.timeout_rule {
            return Err(ApiError::invalid("automod_blocked", format!("Message blocked by AutoMod rule \"{rule}\"")));
        }
        flagged = outcome.flagged;
    }
    sqlx::query("UPDATE messages SET content = $2, edited_at = now(), flagged = flagged OR $3 WHERE id = $1")
        .bind(msg_id)
        .bind(&content)
        .bind(flagged)
        .execute(&state.db)
        .await?;
    let item = messages::get(&state, user.user_id, msg_id).await?;
    publish_updated(&state, &item);
    ok(item)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletedMessage {
    pub id: Uuid,
    pub channel_id: Uuid,
    pub deleted: bool,
}

async fn delete_message(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath((id, msg_id)): ApiPath<(Uuid, Uuid)>,
) -> Reply<DeletedMessage> {
    let access = perms::channel_access(&state.db, id, user.user_id).await?;
    let row = message_in_channel(&state, id, msg_id).await?;
    let is_author = row.author_id == user.user_id;
    if !is_author && !access.has(Permission::DELETE_MESSAGES) {
        return Err(ApiError::forbidden("Missing permission to delete this message"));
    }
    if row.deleted_at.is_none() {
        sqlx::query("UPDATE messages SET deleted_at = now(), pinned = FALSE WHERE id = $1 AND deleted_at IS NULL")
            .bind(msg_id)
            .execute(&state.db)
            .await?;
        if !is_author {
            community::audit(
                &state.db,
                access.channel.community_id,
                user.user_id,
                "message.delete",
                "message",
                Some(msg_id.to_string()),
                None,
                serde_json::json!({ "channelId": id, "authorId": row.author_id }),
            )
            .await?;
        }
        state.hub.publish(&[Topic::Channel(id)], &WsServerEvent::MessageDeleted { channel_id: id, message_id: msg_id });
    }
    ok(DeletedMessage { id: msg_id, channel_id: id, deleted: true })
}

async fn set_pinned(state: &AppState, user: &AuthUser, id: Uuid, msg_id: Uuid, pinned: bool) -> Reply<MessageItem> {
    let access = perms::channel_access(&state.db, id, user.user_id).await?;
    if !(access.has(Permission::DELETE_MESSAGES) || access.has(Permission::MANAGE_CHANNELS)) {
        return Err(ApiError::forbidden("Missing permission to manage pins"));
    }
    let row = message_in_channel(state, id, msg_id).await?;
    if row.deleted_at.is_some() {
        return Err(ApiError::not_found("Message"));
    }
    if pinned {
        sqlx::query("UPDATE messages SET pinned = TRUE, pinned_at = now(), pinned_by = $2 WHERE id = $1")
            .bind(msg_id)
            .bind(user.user_id)
            .execute(&state.db)
            .await?;
    } else {
        sqlx::query("UPDATE messages SET pinned = FALSE, pinned_at = NULL, pinned_by = NULL WHERE id = $1")
            .bind(msg_id)
            .execute(&state.db)
            .await?;
    }
    let item = messages::get(state, user.user_id, msg_id).await?;
    publish_updated(state, &item);
    ok(item)
}

async fn pin(State(state): State<AppState>, user: AuthUser, ApiPath((id, msg_id)): ApiPath<(Uuid, Uuid)>) -> Reply<MessageItem> {
    set_pinned(&state, &user, id, msg_id, true).await
}

async fn unpin(State(state): State<AppState>, user: AuthUser, ApiPath((id, msg_id)): ApiPath<(Uuid, Uuid)>) -> Reply<MessageItem> {
    set_pinned(&state, &user, id, msg_id, false).await
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReactionState {
    pub emoji: String,
    pub count: i64,
    pub reacted_by_me: bool,
}

const MAX_DISTINCT_REACTIONS: i64 = 20;

fn validate_emoji(e: &str) -> ApiResult<String> {
    let e = e.trim();
    if e.is_empty() || e.chars().count() > 64 || e.chars().any(char::is_whitespace) {
        return Err(ApiError::invalid("invalid_emoji", "emoji must be 1-64 non-whitespace characters"));
    }
    Ok(e.to_string())
}

async fn reaction_target(state: &AppState, user: &AuthUser, id: Uuid, msg_id: Uuid) -> ApiResult<()> {
    let access = perms::channel_access(&state.db, id, user.user_id).await?;
    access.require_send()?;
    let row = message_in_channel(state, id, msg_id).await?;
    if row.deleted_at.is_some() {
        return Err(ApiError::not_found("Message"));
    }
    Ok(())
}

async fn reaction_state(state: &AppState, user: Uuid, channel_id: Uuid, msg_id: Uuid, emoji: String) -> ApiResult<ReactionState> {
    let (count, mine): (i64, bool) = sqlx::query_as(
        "SELECT count(*), COALESCE(bool_or(user_id = $3), FALSE) FROM message_reactions WHERE message_id = $1 AND emoji = $2",
    )
    .bind(msg_id)
    .bind(&emoji)
    .bind(user)
    .fetch_one(&state.db)
    .await?;
    state.hub.publish(
        &[Topic::Channel(channel_id)],
        &WsServerEvent::ReactionUpdated { channel_id, message_id: msg_id, emoji: emoji.clone(), count },
    );
    Ok(ReactionState { emoji, count, reacted_by_me: mine })
}

async fn toggle_reaction(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath((id, msg_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(req): ApiJson<ToggleReactionRequest>,
) -> Reply<ReactionState> {
    reaction_target(&state, &user, id, msg_id).await?;
    let emoji = validate_emoji(&req.emoji)?;
    let removed = sqlx::query("DELETE FROM message_reactions WHERE message_id = $1 AND user_id = $2 AND emoji = $3")
        .bind(msg_id)
        .bind(user.user_id)
        .bind(&emoji)
        .execute(&state.db)
        .await?
        .rows_affected();
    if removed == 0 {
        let (distinct, exists): (i64, bool) = sqlx::query_as(
            "SELECT count(DISTINCT emoji), COALESCE(bool_or(emoji = $2), FALSE) FROM message_reactions WHERE message_id = $1",
        )
        .bind(msg_id)
        .bind(&emoji)
        .fetch_one(&state.db)
        .await?;
        if !exists && distinct >= MAX_DISTINCT_REACTIONS {
            return Err(ApiError::invalid("too_many_reactions", "This message has reached the reaction limit"));
        }
        sqlx::query("INSERT INTO message_reactions (message_id, user_id, emoji) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
            .bind(msg_id)
            .bind(user.user_id)
            .bind(&emoji)
            .execute(&state.db)
            .await?;
    }
    ok(reaction_state(&state, user.user_id, id, msg_id, emoji).await?)
}

#[derive(Debug, Deserialize)]
pub struct EmojiQuery {
    pub emoji: Option<String>,
}

/// Extracts `emoji` from `?emoji=` or an optional JSON body (`DELETE` bodies are optional).
pub(crate) fn emoji_from(q: &EmojiQuery, body: &Bytes) -> ApiResult<String> {
    if let Some(e) = &q.emoji {
        return validate_emoji(e);
    }
    if !body.is_empty() {
        let req: ToggleReactionRequest =
            serde_json::from_slice(body).map_err(|e| ApiError::invalid("invalid_json", e.to_string()))?;
        return validate_emoji(&req.emoji);
    }
    Err(ApiError::invalid("invalid_emoji", "emoji is required (query or body)"))
}

async fn remove_reaction(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath((id, msg_id)): ApiPath<(Uuid, Uuid)>,
    ApiQuery(q): ApiQuery<EmojiQuery>,
    body: Bytes,
) -> Reply<ReactionState> {
    let emoji = emoji_from(&q, &body)?;
    reaction_target(&state, &user, id, msg_id).await?;
    sqlx::query("DELETE FROM message_reactions WHERE message_id = $1 AND user_id = $2 AND emoji = $3")
        .bind(msg_id)
        .bind(user.user_id)
        .bind(&emoji)
        .execute(&state.db)
        .await?;
    ok(reaction_state(&state, user.user_id, id, msg_id, emoji).await?)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadMarker {
    pub channel_id: Uuid,
    pub last_read_message_id: Option<Uuid>,
    pub last_read_at: DateTime<Utc>,
}

async fn mark_read(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    body: Bytes,
) -> Reply<ReadMarker> {
    perms::channel_access(&state.db, id, user.user_id).await?;
    let req: MarkReadRequest = if body.is_empty() {
        MarkReadRequest { last_read_message_id: None }
    } else {
        serde_json::from_slice(&body).map_err(|e| ApiError::invalid("invalid_json", e.to_string()))?
    };
    let at: DateTime<Utc> = match req.last_read_message_id {
        Some(m) => sqlx::query_scalar("SELECT created_at FROM messages WHERE id = $1 AND channel_id = $2")
            .bind(m)
            .bind(id)
            .fetch_optional(&state.db)
            .await?
            .ok_or_else(|| ApiError::invalid("invalid_message", "lastReadMessageId must be a message in this channel"))?,
        None => Utc::now(),
    };
    let last_read_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO channel_reads (user_id, channel_id, last_read_message_id, last_read_at) VALUES ($1, $2, $3, $4)
         ON CONFLICT (user_id, channel_id) DO UPDATE SET last_read_message_id = EXCLUDED.last_read_message_id,
             last_read_at = EXCLUDED.last_read_at
         RETURNING last_read_at",
    )
    .bind(user.user_id)
    .bind(id)
    .bind(req.last_read_message_id)
    .bind(at)
    .fetch_one(&state.db)
    .await?;
    ok(ReadMarker { channel_id: id, last_read_message_id: req.last_read_message_id, last_read_at })
}
