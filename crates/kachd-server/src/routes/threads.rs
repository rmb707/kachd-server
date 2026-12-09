//! Threads: list/create per channel, thread timelines and replies.

use axum::{extract::State, routing::get, Router};
use chrono::{DateTime, Utc};
use kachd_protocol::{
    messaging::{CreateThreadRequest, MessageItem, SendMessageRequest, ThreadSummary},
    Page,
};
use uuid::Uuid;

use super::messages::{bypasses_slowmode, page_messages, ListQuery};
use crate::{
    auth::AuthUser,
    domain::messages::{self, PostMessage},
    error::{is_unique_violation, ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiPath, ApiQuery},
    perms,
    state::AppState,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/channels/{id}/threads", get(list_threads).post(create_thread))
        .route("/api/v1/threads/{thread_id}/messages", get(thread_messages).post(post_thread_message))
}

#[derive(sqlx::FromRow)]
struct ThreadRow {
    id: Uuid,
    channel_id: Uuid,
    root_message_id: Option<Uuid>,
    title: String,
    created_by: Option<Uuid>,
    archived: bool,
    last_message_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    message_count: i64,
}

const THREAD_SELECT: &str = "SELECT t.id, t.channel_id, t.root_message_id, t.title, t.created_by, t.archived, t.last_message_at, t.created_at,
        (SELECT count(*) FROM messages m WHERE m.thread_id = t.id AND m.deleted_at IS NULL) AS message_count
     FROM threads t";

impl From<ThreadRow> for ThreadSummary {
    fn from(r: ThreadRow) -> Self {
        Self {
            id: r.id,
            channel_id: r.channel_id,
            root_message_id: r.root_message_id,
            title: r.title,
            // Older clients require a UUID for this historical attribution.
            created_by: r.created_by.unwrap_or_default(),
            message_count: r.message_count,
            archived: r.archived,
            last_message_at: r.last_message_at,
            created_at: r.created_at,
        }
    }
}

async fn load_thread(state: &AppState, id: Uuid) -> ApiResult<ThreadSummary> {
    let row: ThreadRow = sqlx::query_as(&format!("{THREAD_SELECT} WHERE t.id = $1"))
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("Thread"))?;
    Ok(row.into())
}

async fn list_threads(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<Vec<ThreadSummary>> {
    perms::channel_access(&state.db, id, user.user_id).await?;
    let rows: Vec<ThreadRow> = sqlx::query_as(&format!(
        "{THREAD_SELECT} WHERE t.channel_id = $1 ORDER BY COALESCE(t.last_message_at, t.created_at) DESC LIMIT 200"
    ))
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    ok(rows.into_iter().map(Into::into).collect())
}

async fn create_thread(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateThreadRequest>,
) -> Reply<ThreadSummary> {
    let access = perms::channel_access(&state.db, id, user.user_id).await?;
    access.require_send()?;
    let title = req.title.trim();
    if title.is_empty() || title.chars().count() > 100 {
        return Err(ApiError::invalid("invalid_title", "Thread title must be 1-100 characters"));
    }
    if let Some(root) = req.root_message_id {
        let ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM messages WHERE id = $1 AND channel_id = $2 AND thread_id IS NULL AND deleted_at IS NULL)",
        )
        .bind(root)
        .bind(id)
        .fetch_one(&state.db)
        .await?;
        if !ok {
            return Err(ApiError::invalid("invalid_root", "rootMessageId must be a top-level message in this channel"));
        }
    }
    let thread_id: Uuid = sqlx::query_scalar(
        "INSERT INTO threads (channel_id, root_message_id, title, created_by) VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(id)
    .bind(req.root_message_id)
    .bind(title)
    .bind(user.user_id)
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        if is_unique_violation(&e) {
            ApiError::conflict("thread_exists", "That message already has a thread")
        } else {
            e.into()
        }
    })?;
    if let Some(content) = req.initial_content.filter(|c| !c.trim().is_empty()) {
        messages::post_channel_message(
            &state,
            &access.channel,
            PostMessage {
                thread_id: Some(thread_id),
                author_id: user.user_id,
                content,
                bypass_slowmode: true,
                ..Default::default()
            },
        )
        .await?;
    }
    ok(load_thread(&state, thread_id).await?)
}

async fn thread_messages(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(thread_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<ListQuery>,
) -> Reply<Page<MessageItem>> {
    let thread = load_thread(&state, thread_id).await?;
    perms::channel_access(&state.db, thread.channel_id, user.user_id).await?;
    ok(page_messages(&state, user.user_id, thread.channel_id, Some(thread_id), &q).await?)
}

async fn post_thread_message(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(thread_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<SendMessageRequest>,
) -> Reply<MessageItem> {
    let thread = load_thread(&state, thread_id).await?;
    let access = perms::channel_access(&state.db, thread.channel_id, user.user_id).await?;
    if thread.archived {
        return Err(ApiError::conflict("thread_archived", "This thread is archived"));
    }
    access.require_send()?;
    if let Some(reply) = req.reply_to_id {
        let ok: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM messages WHERE id = $1 AND thread_id = $2)")
            .bind(reply)
            .bind(thread_id)
            .fetch_one(&state.db)
            .await?;
        if !ok {
            return Err(ApiError::invalid("invalid_reply", "replyToId must reference a message in this thread"));
        }
    }
    let item = messages::post_channel_message(
        &state,
        &access.channel,
        PostMessage {
            thread_id: Some(thread_id),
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
