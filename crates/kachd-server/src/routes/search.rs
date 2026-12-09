//! Permission-checked search over channels and channel messages.
//!
//! Only channels the caller can view are searched; NSFW channels, deleted
//! messages and authors in a block relationship with the caller are excluded.

use axum::{extract::State, routing::get, Router};
use kachd_protocol::messaging::SearchResponse;
use serde::Deserialize;
use uuid::Uuid;

use crate::{
    auth::AuthUser,
    domain::messages::{self, MessageRow, MESSAGE_COLS},
    error::{ok, ApiError, Reply},
    extract::ApiQuery,
    perms,
    state::AppState,
    util,
};

pub fn router() -> Router<AppState> {
    Router::new().route("/api/v1/search", get(search))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchQuery {
    pub q: String,
    pub community_id: Option<Uuid>,
    pub channel_id: Option<Uuid>,
    pub cursor: Option<Uuid>,
    pub limit: Option<i64>,
}

async fn search(State(state): State<AppState>, user: AuthUser, ApiQuery(q): ApiQuery<SearchQuery>) -> Reply<SearchResponse> {
    let term = q.q.trim();
    if term.chars().count() < 2 || term.chars().count() > 200 {
        return Err(ApiError::invalid("invalid_query", "q must be 2-200 characters"));
    }
    let limit = util::page_limit(q.limit, 25, 100);
    let mut channels = perms::viewable_channels(&state.db, user.user_id, q.community_id).await?;
    channels.retain(|(c, _)| !c.nsfw && q.channel_id.is_none_or(|id| id == c.id));
    let ids: Vec<Uuid> = channels.iter().map(|(c, _)| c.id).collect();
    let blocked = perms::block_set(&state.db, user.user_id).await?;
    let pattern = format!("%{}%", util::like_escape(term));

    let mut rows: Vec<MessageRow> = if ids.is_empty() {
        vec![]
    } else {
        sqlx::query_as(&format!(
            "SELECT {MESSAGE_COLS} FROM messages m
             WHERE m.channel_id = ANY($1) AND m.deleted_at IS NULL AND m.content ILIKE $2 ESCAPE '\\'
               AND NOT (m.author_id = ANY($3))
               AND ($4::uuid IS NULL OR (m.created_at, m.id) < (SELECT c.created_at, c.id FROM messages c WHERE c.id = $4))
             ORDER BY m.created_at DESC, m.id DESC LIMIT $5"
        ))
        .bind(&ids)
        .bind(&pattern)
        .bind(&blocked)
        .bind(q.cursor)
        .bind(limit + 1)
        .fetch_all(&state.db)
        .await?
    };
    let has_more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    let next_cursor = if has_more { rows.last().map(|r| r.id.to_string()) } else { None };
    let messages = messages::hydrate(&state, user.user_id, rows).await?;

    let needle = term.to_lowercase();
    let channel_hits = if q.cursor.is_none() {
        channels
            .iter()
            .filter(|(c, _)| {
                c.name.to_lowercase().contains(&needle)
                    || c.topic.as_deref().is_some_and(|t| t.to_lowercase().contains(&needle))
            })
            .take(25)
            .map(|(c, _)| c.to_info(0))
            .collect()
    } else {
        vec![]
    };
    ok(SearchResponse { messages, channels: channel_hits, next_cursor })
}
