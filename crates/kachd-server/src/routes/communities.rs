//! Community CRUD, join/leave, public discovery and the cross-community home feed.

use axum::{
    extract::State,
    routing::{get, post},
    Router,
};
use chrono::{DateTime, Utc};
use kachd_protocol::{
    community::{CommunitySummary, CreateCommunityRequest, HomeActivityItem, UpdateCommunityRequest},
    Page, Permission,
};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    realtime::subscriptions,
    auth::{AuthUser, MaybeAuthUser},
    domain::community as dc,
    error::{ok, ApiError, ApiResult, Reply},
    extract::{ApiJson, ApiPath, ApiQuery},
    perms::{self, CommunityRow, COMMUNITY_COLS},
    routes::account::validate_media_url,
    state::AppState,
    util,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/communities", get(list_mine).post(create))
        .route("/api/v1/communities/{id}", get(get_one).patch(update).delete(delete_one))
        .route("/api/v1/communities/{id}/join", post(join))
        .route("/api/v1/communities/{id}/leave", post(leave))
        .route("/api/v1/discover", get(discover))
        .route("/api/v1/home/activity", get(home_activity))
}

/// Re-checks every live channel subscription in a community (after role/permission changes).
pub(crate) async fn revalidate_community_channels(state: &AppState, community_id: Uuid) -> ApiResult<()> {
    let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM channels WHERE community_id = $1")
        .bind(community_id)
        .fetch_all(&state.db)
        .await?;
    for id in ids {
        dc::revalidate_channel_subscribers(state, id).await?;
    }
    Ok(())
}

/// A community the caller may see: members always, everyone for public communities.
async fn visible_community(state: &AppState, id: Uuid, viewer: Option<Uuid>) -> ApiResult<CommunityRow> {
    let row = perms::load_community(&state.db, id).await?;
    if row.visibility == "public" {
        return Ok(row);
    }
    if let Some(uid) = viewer {
        if perms::member_ctx(&state.db, id, uid).await?.is_some() {
            return Ok(row);
        }
    }
    Err(ApiError::not_found("Community"))
}

async fn list_mine(State(state): State<AppState>, user: AuthUser) -> Reply<Vec<CommunitySummary>> {
    let rows: Vec<CommunityRow> = sqlx::query_as(&format!(
        "SELECT {COMMUNITY_COLS} FROM communities WHERE id IN (SELECT community_id FROM community_members WHERE user_id = $1)
         ORDER BY name, id"
    ))
    .bind(user.user_id)
    .fetch_all(&state.db)
    .await?;
    ok(dc::summaries(&state.db, Some(user.user_id), rows).await?)
}

async fn create(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<CreateCommunityRequest>,
) -> Reply<CommunitySummary> {
    let owned: i64 = sqlx::query_scalar("SELECT count(*) FROM communities WHERE owner_id = $1")
        .bind(user.user_id)
        .fetch_one(&state.db)
        .await?;
    if owned >= 100 && !user.is_instance_owner {
        return Err(ApiError::forbidden_code("community_limit", "You own the maximum number of communities"));
    }
    let (row, _general) = dc::create_community(&state.db, user.user_id, &req).await?;
    subscriptions::community_joined(&state, row.id, user.user_id).await;
    ok(dc::summary(&state.db, Some(user.user_id), row).await?)
}

async fn get_one(State(state): State<AppState>, MaybeAuthUser(user): MaybeAuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<CommunitySummary> {
    let viewer = user.map(|u| u.user_id);
    let row = visible_community(&state, id, viewer).await?;
    ok(dc::summary(&state.db, viewer, row).await?)
}

async fn update(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateCommunityRequest>,
) -> Reply<CommunitySummary> {
    let member = perms::require_member(&state.db, id, user.user_id).await?;
    member.require(Permission::MANAGE_COMMUNITY, "manage this community")?;
    let name = match req.name {
        Some(n) => {
            let n = n.trim().to_string();
            if n.is_empty() || n.chars().count() > 100 {
                return Err(ApiError::invalid("invalid_name", "Community name must be 1-100 characters"));
            }
            Some(n)
        }
        None => None,
    };
    if let Some(v) = &req.visibility {
        dc::validate_visibility(v)?;
    }
    let desc = req.description.map(|d| d.trim().to_string());
    if desc.as_ref().is_some_and(|d| d.chars().count() > 2000) {
        return Err(ApiError::invalid("invalid_description", "Description must be at most 2000 characters"));
    }
    let topic = req.topic.map(|t| t.trim().to_lowercase());
    for (field, v) in [("iconUrl", &req.icon_url), ("bannerUrl", &req.banner_url)] {
        if let Some(u) = v.as_deref().filter(|u| !u.trim().is_empty()) {
            validate_media_url(field, u.trim())?;
        }
    }
    let clear = |v: Option<String>| v.map(|s| s.trim().to_string());
    let (icon, banner) = (clear(req.icon_url), clear(req.banner_url));
    sqlx::query(
        "UPDATE communities SET
            name        = COALESCE($2, name),
            description = CASE WHEN $3 THEN NULLIF($4, '') ELSE description END,
            visibility  = COALESCE($5, visibility),
            topic       = CASE WHEN $6 THEN NULLIF($7, '') ELSE topic END,
            icon_url    = CASE WHEN $8 THEN NULLIF($9, '') ELSE icon_url END,
            banner_url  = CASE WHEN $10 THEN NULLIF($11, '') ELSE banner_url END,
            updated_at  = now()
         WHERE id = $1",
    )
    .bind(id)
    .bind(&name)
    .bind(desc.is_some())
    .bind(&desc)
    .bind(&req.visibility)
    .bind(topic.is_some())
    .bind(&topic)
    .bind(icon.is_some())
    .bind(&icon)
    .bind(banner.is_some())
    .bind(&banner)
    .execute(&state.db)
    .await?;
    dc::audit(&state.db, id, user.user_id, "community.update", "community", Some(id.to_string()), None, json!({})).await?;
    let row = perms::load_community(&state.db, id).await?;
    ok(dc::summary(&state.db, Some(user.user_id), row).await?)
}

async fn delete_one(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<Value> {
    let member = perms::require_member(&state.db, id, user.user_id).await?;
    if !member.is_owner() {
        return Err(ApiError::forbidden("Only the community owner can delete it"));
    }
    let members: Vec<Uuid> = sqlx::query_scalar("SELECT user_id FROM community_members WHERE community_id = $1")
        .bind(id)
        .fetch_all(&state.db)
        .await?;
    for m in members {
        dc::revoke_community_topics(&state, id, m).await?;
    }
    sqlx::query("DELETE FROM communities WHERE id = $1").bind(id).execute(&state.db).await?;
    tracing::info!(community = %id, actor = %user.user_id, "community deleted");
    ok(json!({ "deleted": true, "id": id }))
}

async fn join(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<CommunitySummary> {
    let row = perms::load_community(&state.db, id).await?;
    if perms::member_ctx(&state.db, id, user.user_id).await?.is_none() {
        if row.visibility != "public" {
            return Err(ApiError::forbidden_code("invite_required", "This community can only be joined with an invite"));
        }
        dc::add_member(&state.db, id, user.user_id, "member").await?;
        subscriptions::community_joined(&state, id, user.user_id).await;
    }
    ok(dc::summary(&state.db, Some(user.user_id), row).await?)
}

async fn leave(State(state): State<AppState>, user: AuthUser, ApiPath(id): ApiPath<Uuid>) -> Reply<Value> {
    let member = perms::require_member(&state.db, id, user.user_id).await?;
    if member.is_owner() {
        return Err(ApiError::conflict("owner_cannot_leave", "The owner cannot leave; delete the community instead"));
    }
    dc::remove_member(&state, id, user.user_id).await?;
    ok(json!({ "left": true }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoverQuery {
    pub q: Option<String>,
    pub topic: Option<String>,
    pub limit: Option<i64>,
    pub cursor: Option<String>,
}

async fn discover(
    State(state): State<AppState>,
    MaybeAuthUser(user): MaybeAuthUser,
    ApiQuery(q): ApiQuery<DiscoverQuery>,
) -> Reply<Page<CommunitySummary>> {
    let limit = util::page_limit(q.limit, 24, 100);
    let offset: i64 = match q.cursor.as_deref() {
        None | Some("") => 0,
        Some(c) => c.parse().map_err(|_| ApiError::invalid("invalid_cursor", "cursor is invalid"))?,
    };
    let pattern = util::non_empty(q.q).map(|s| format!("%{}%", util::like_escape(&s)));
    let topic = util::non_empty(q.topic).map(|t| t.to_lowercase());
    let mut rows: Vec<CommunityRow> = sqlx::query_as(&format!(
        "SELECT {COMMUNITY_COLS} FROM communities c
         WHERE c.visibility = 'public'
           AND ($1::text IS NULL OR c.name ILIKE $1 ESCAPE '\\' OR c.description ILIKE $1 ESCAPE '\\' OR c.slug ILIKE $1 ESCAPE '\\')
           AND ($2::text IS NULL OR c.topic = $2)
         ORDER BY (SELECT count(*) FROM community_members m WHERE m.community_id = c.id) DESC, c.created_at DESC, c.id
         LIMIT $3 OFFSET $4"
    ))
    .bind(&pattern)
    .bind(&topic)
    .bind(limit + 1)
    .bind(offset.max(0))
    .fetch_all(&state.db)
    .await?;
    let next = if rows.len() as i64 > limit {
        rows.truncate(limit as usize);
        Some((offset + limit).to_string())
    } else {
        None
    };
    let items = dc::summaries(&state.db, user.map(|u| u.user_id), rows).await?;
    ok(Page::new(items, next))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityQuery {
    pub limit: Option<i64>,
}

#[derive(sqlx::FromRow)]
struct ActivityRow {
    id: Uuid,
    community_id: Uuid,
    community_name: String,
    channel_id: Uuid,
    channel_name: String,
    author_id: Uuid,
    author_name: String,
    author_avatar_url: Option<String>,
    content: String,
    created_at: DateTime<Utc>,
}

async fn home_activity(
    State(state): State<AppState>,
    user: AuthUser,
    ApiQuery(q): ApiQuery<ActivityQuery>,
) -> Reply<Vec<HomeActivityItem>> {
    let limit = util::page_limit(q.limit, 50, 100);
    let channels = perms::viewable_channels(&state.db, user.user_id, None).await?;
    let ids: Vec<Uuid> = channels.iter().map(|(c, _)| c.id).collect();
    if ids.is_empty() {
        return ok(vec![]);
    }
    let blocked = perms::block_set(&state.db, user.user_id).await?;
    let rows: Vec<ActivityRow> = sqlx::query_as(
        "SELECT m.id, c.community_id, co.name AS community_name, c.id AS channel_id, c.name AS channel_name,
                m.author_id, u.display_name AS author_name, u.avatar_url AS author_avatar_url, m.content, m.created_at
         FROM messages m
         JOIN channels c ON c.id = m.channel_id
         JOIN communities co ON co.id = c.community_id
         JOIN users u ON u.id = m.author_id
         WHERE m.channel_id = ANY($1) AND m.thread_id IS NULL AND m.deleted_at IS NULL
           AND NOT (m.author_id = ANY($2))
         ORDER BY m.created_at DESC, m.id DESC
         LIMIT $3",
    )
    .bind(&ids)
    .bind(&blocked)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;
    ok(rows
        .into_iter()
        .map(|r| HomeActivityItem {
            id: r.id,
            community_id: r.community_id,
            community_name: r.community_name,
            channel_id: r.channel_id,
            channel_name: r.channel_name,
            author_id: r.author_id,
            author_name: r.author_name,
            author_avatar_url: r.author_avatar_url,
            excerpt: util::excerpt(&r.content, 200),
            created_at: r.created_at,
        })
        .collect())
}
